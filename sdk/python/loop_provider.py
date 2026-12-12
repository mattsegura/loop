"""Loop/1 Python provider SDK. Standard library only. See sdk/python/README.md."""

import argparse
import ast
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import sys

ROOT = Path(__file__).resolve().parent
ACTIONS = {}
MAX_INPUT, MAX_OUTPUT = 32768, 65536


class Rejected(Exception):
    """Use only before a side effect. Unexpected failures have unknown outcome."""


def read_source(policy, key, limit):
    path = policy["sources"].get(key)
    if path is None:
        raise Rejected("not_found")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Rejected("unavailable")
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise Rejected("unavailable")
            return raw.decode("utf-8")
    except (OSError, UnicodeError):
        raise Rejected("unavailable") from None


def action(name, contract):
    def register(handler):
        if name in ACTIONS:
            raise ValueError("Duplicate action")
        ACTIONS[name] = contract, handler
        return handler

    return register


def encode(value):
    return json.dumps(
        value, allow_nan=False, ensure_ascii=False, separators=(",", ":")
    ).encode()


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate key")
    return obj


def read_json(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_number)


def invalid_number(_):
    raise ValueError("Non-finite number")


def check(schema, value):
    """Closed, bounded subset of JSON Schema used by the class library."""
    kind = schema["type"]
    if kind == "object":
        fields = schema["properties"]
        if (
            not isinstance(value, dict)
            or set(value) - fields.keys()
            or set(schema["required"]) - value.keys()
        ):
            raise ValueError("Invalid fields")
        for k, v in value.items():
            check(fields[k], v)
    elif kind == "array":
        if not isinstance(value, list) or len(value) > schema["maxItems"]:
            raise ValueError("Invalid array")
        for item in value:
            check(schema["items"], item)
    elif kind == "string":
        if (
            not isinstance(value, str)
            or not schema["minLength"] <= len(value) <= schema["maxLength"]
        ):
            raise ValueError("Invalid string")
        value.encode()
    elif kind == "integer":
        if (
            type(value) is not int
            or not schema["minimum"] <= value <= schema["maximum"]
        ):
            raise ValueError("Invalid integer")
    elif kind != "boolean" or type(value) is not bool:
        raise ValueError("Invalid type")


def validate_schema(s):
    fields = {
        "object": {"properties", "required", "additionalProperties"},
        "array": {"items", "maxItems"},
        "string": {"minLength", "maxLength"},
        "integer": {"minimum", "maximum"},
        "boolean": set(),
    }
    kind = s["type"]
    if kind not in fields or set(s) != fields[kind] | {"type"}:
        raise ValueError("Unsupported schema keywords")
    if kind == "object":
        if (
            s["additionalProperties"] is not False
            or not set(s["required"]) <= s["properties"].keys()
        ):
            raise ValueError("Expected a closed object")
        for field in s["properties"].values():
            validate_schema(field)
    elif kind == "array":
        if type(s["maxItems"]) is not int or s["maxItems"] < 0:
            raise ValueError("Invalid array bound")
        validate_schema(s["items"])
    elif kind in ("string", "integer"):
        low, high = (
            ("minLength", "maxLength") if kind == "string" else ("minimum", "maximum")
        )
        if (
            type(s[low]) is not int
            or type(s[high]) is not int
            or s[high] < s[low]
            or kind == "string"
            and s[low] < 0
        ):
            raise ValueError("Invalid bounds")


def build(args):
    # Review must never import the provider. Accept only literal declarations.
    source = args.provider.read_bytes()
    classes = read_json(args.classes.read_bytes())
    targets = []
    names = set()
    for node in ast.parse(source).body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for d in node.decorator_list:
            if not isinstance(d, ast.Call) or getattr(d.func, "id", "") != "action":
                continue
            name, cls = map(ast.literal_eval, d.args)
            if name in names or not name.startswith(args.name + "."):
                raise ValueError("Use unique package.action names")
            names.add(name)
            if (
                not re.fullmatch(
                    r"[a-z][a-z0-9-]*(?:[.][a-z][a-z0-9-]*)+@[1-9][0-9]*", cls
                )
                or len(cls) > 128
                or int(cls.split("@")[1]) > 4294967295
            ):
                raise ValueError("Expected a canonical class and major version")
            spec = dict(classes[cls])
            if (
                set(spec)
                != {"inputs", "outputs", "effect", "safeToRetry", "description"}
                or spec["effect"] not in ("readOnly", "reversible", "irreversible")
                or type(spec["safeToRetry"]) is not bool
            ):
                raise ValueError("Invalid contract metadata")
            for k in ("inputs", "outputs"):
                validate_schema(spec[k])
                if spec[k]["type"] != "object":
                    raise ValueError("Contract inputs and outputs must be objects")
            targets.append(
                dict(
                    name=name,
                    kind="cmd",
                    noArgs=True,
                    timeoutSecs=15,
                    program=sys.executable,
                    fixedArgs=["-ISB", "./loop_provider.py", "launch", name],
                    description=spec.pop("description"),
                    capability={"class": cls, **spec},
                )
            )
    if not targets:
        raise ValueError("No @action declarations")
    files = {}
    for source_arg in args.source:
        key, path = source_arg.split("=", 1)
        file = Path(path).resolve(strict=True)
        if (
            not re.fullmatch(r"[a-zA-Z0-9._ -]{1,64}", key)
            or key in files
            or not file.is_file()
            or file.name.lower().startswith(".env")
            or file.suffix.lower() == ".pem"
        ):
            raise ValueError(
                "Select an explicit regular source file with a unique label"
            )
        files[key] = str(file)
    os.umask(0o077)
    data = None
    if args.data:
        path = args.data.absolute()
        marker = path / ".loop-provider"
        if not path.exists():
            path.mkdir(mode=0o700)
            marker.write_text(args.name)
        if (
            path.is_symlink()
            or path.stat().st_uid != os.geteuid()
            or path.stat().st_mode & 0o077
            or not marker.is_file()
            or marker.read_text() != args.name
        ):
            raise ValueError("Use a dedicated private provider directory")
        data = str(path.resolve())
    policy = dict(
        isolation=args.isolation,
        sources=files,
        data=data,
        runtime=str(Path(sys.base_prefix).resolve()),
    )
    if len(encode(policy)) > 32768:
        raise ValueError("Authority declaration exceeds the review limit")
    manifest = dict(
        schemaVersion=1,
        name=args.name,
        version=args.version,
        files=["adapter.py", "authority.json"],
        targets=targets,
    )
    args.output.mkdir(mode=0o700)
    (args.output / "loop.json").write_bytes(encode(manifest))
    (args.output / "authority.json").write_bytes(encode(policy))
    (args.output / "adapter.py").write_bytes(source)
    shutil.copyfile(__file__, args.output / "loop_provider.py")
    print(json.dumps(policy, indent=2))


# Only the launcher sees host privileges. Provider code is loaded after confinement.
MAC = """(version 1)
(deny default)
(allow sysctl-read)
(allow process-info* (target self))
(allow file-read-metadata)
(allow file-read* file-map-executable
    (subpath "/System/Library") (subpath "/usr/lib")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/usr/lib")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library")
    (subpath (param "RUNTIME"))
    (subpath (param "PACKAGE")) (literal "/dev/null") (literal "/dev/urandom"))
(allow file-write-data (literal "/dev/null"))
"""


def launch(name, policy):
    python = sys.executable
    cmd = [python, "-ISB", str(ROOT / "loop_provider.py"), "worker", name]
    data, files = policy["data"], list(policy["sources"].values())
    for source in files:
        # Never widen a mount to a directory or follow a replaced source link.
        path = Path(source)
        if path.resolve(strict=True) != path or not path.is_file():
            raise RuntimeError("Selected source changed type or location")
    if data:
        dpath = Path(data)
        dstat = os.lstat(dpath)
        if (
            dpath.resolve(strict=True) != dpath
            or not dpath.is_dir()
            or str(dpath) == "/"
            or dstat.st_uid != os.geteuid()
            or dstat.st_mode & 0o077
            or any(Path(f).is_relative_to(dpath) for f in files)
        ):
            raise RuntimeError("Selected data directory failed safety checks")
    if policy["isolation"] == "process":
        os.execve(python, cmd, {})
    if policy["isolation"] != "sandbox":
        raise RuntimeError("Unknown isolation")
    if sys.platform == "darwin":
        sb = MAC
        params = {"PACKAGE": str(ROOT), "RUNTIME": str(Path(sys.base_prefix).resolve())}
        if params["RUNTIME"] == "/":
            raise RuntimeError("Expected a dedicated Python installation")
        for index, file in enumerate(files):
            key = f"SRC{index}"
            params[key] = file
            sb += f'(allow file-read-data (literal (param "{key}")))\n'
        if data:
            params["DATA"] = data
            sb += '(allow file-read* file-write* (subpath (param "DATA")))\n'
        # Apply the profile before opening the adapter. No further exec is needed.
        import ctypes
        import socket

        init = ctypes.CDLL("/usr/lib/libsandbox.dylib").sandbox_init_with_parameters
        char = ctypes.c_char_p
        init.argtypes = [
            char,
            ctypes.c_uint64,
            ctypes.POINTER(char),
            ctypes.POINTER(char),
        ]
        error = char()
        values = [os.fsencode(v) for pair in params.items() for v in pair] + [None]
        if (
            init(sb.encode(), 0, (char * len(values))(*values), ctypes.byref(error))
            != 0
        ):
            raise RuntimeError("Cannot restrict provider")
        # Confirm network confinement before running adapter code.
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind(("127.0.0.1", 0))
            finally:
                sock.close()
        except OSError:
            return
        raise RuntimeError("Sandbox self-test failed")
    elif sys.platform == "linux":
        argv = [
            "/usr/bin/bwrap",
            "--unshare-all",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
        runtime_root = str(Path(sys.base_prefix).resolve())
        ro_paths = ["/usr", "/lib", "/lib64", str(ROOT), *files]
        if runtime_root not in ("/", "/usr"):
            ro_paths.append(runtime_root)
        for folder in ro_paths:
            if os.path.exists(folder):
                argv.extend(["--ro-bind", folder, folder])
        if data:
            argv.extend(["--bind", data, data])
        argv.extend(["--", *cmd])
    else:
        raise RuntimeError("No sandbox for this platform")
    os.execve(argv[0], argv, {})


def worker(name, policy):
    spec = next(
        t["capability"]
        for t in read_json((ROOT / "loop.json").read_bytes())["targets"]
        if t["name"] == name
    )
    cls = spec["class"]
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("Oversized")
        request = read_json(raw)
        if (
            not isinstance(request, dict)
            or set(request) != {"class", "input"}
            or request["class"] != cls
        ):
            raise ValueError("Wrong class")
        check(spec["inputs"], request["input"])
    except (ValueError, TypeError, RecursionError):
        raise Rejected("invalid_input") from None
    saved_fd = os.dup(1)
    saved_stdout = sys.stdout
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull_fd, 1)
        sys.stdout = open(os.devnull, "w")
        sys.modules["loop_provider"] = sys.modules[__name__]
        runpy.run_path(str(ROOT / "adapter.py"))
        registered, handler = ACTIONS[name]
        if registered != cls:
            raise RuntimeError("Inconsistent class")
        result = handler(request["input"], policy)
    finally:
        if sys.stdout is not saved_stdout:
            sys.stdout.close()
        sys.stdout = saved_stdout
        os.dup2(saved_fd, 1)
        os.close(saved_fd)
        os.close(devnull_fd)
    check(spec["outputs"], result)
    payload = encode({"class": cls, "output": result})
    if len(payload) > MAX_OUTPUT:
        raise RuntimeError("Output limit")
    sys.stdout.buffer.write(payload)


def main():
    if len(sys.argv) == 3 and sys.argv[1] in ("launch", "worker"):
        name = sys.argv[2]
        policy = read_json((ROOT / "authority.json").read_bytes())
        try:
            if sys.argv[1] == "launch":
                launch(name, policy)
            worker(name, policy)
        except Rejected as error:
            cls = next(
                t["capability"]["class"]
                for t in read_json((ROOT / "loop.json").read_bytes())["targets"]
                if t["name"] == name
            )
            code = (
                str(error)
                if str(error) in {"not_found", "invalid_input", "unavailable"}
                else "rejected"
            )
            sys.stdout.buffer.write(
                encode(
                    {
                        "class": cls,
                        "error": {"code": code, "message": "Provider rejected request"},
                    }
                )
            )
            return 2
        except Exception:
            # No stack trace, local paths, input, or false assurance about effects.
            return 70
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["build"])
    parser.add_argument("provider", type=Path)
    parser.add_argument("--name", required=True)
    parser.add_argument(
        "--classes", type=Path, default=ROOT.parents[1] / "protocol/classes.json"
    )
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--source", action="append", default=[], metavar="LABEL=FILE")
    parser.add_argument(
        "--data", type=Path, help="Dedicated persistent directory outside the package"
    )
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--isolation", choices=["sandbox", "process"], default="sandbox"
    )
    build(parser.parse_args())
    return 0


if __name__ == "__main__":
    sys.exit(main())
