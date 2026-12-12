"""Optional owner workflows. Read package contents without executing them."""

import argparse
import gzip
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

BIN = os.environ.get("LOOP_WORKFLOW_BIN", "loop")
LIMIT = 16 * 1024 * 1024


def core(*args):
    p = subprocess.run(
        [BIN, "--json", *args],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=20,
    )
    data = json.loads(p.stdout)
    if p.returncode:
        raise ValueError(data.get("error", "Core rejected the package"))
    return data


def fetch(url):
    class Direct(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise ValueError("Unexpected redirect")

    with urllib.request.build_opener(Direct).open(url, timeout=12) as response:
        raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("Package download exceeds 16 MiB")
        return raw


def unpack(raw, target, folder):
    # Never extract a tar member by its supplied path. Copy only regular files
    # directly in the selected directory, with no archive modes or ownership.
    if folder and not all(
        re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", x) for x in folder.split("/")
    ):
        raise ValueError("Invalid package directory")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as zipped:
        content = zipped.read(LIMIT + 1)
    if len(content) > LIMIT:
        raise ValueError("Expanded archive exceeds 16 MiB")
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as archive:
        root = None
        for i, item in enumerate(archive):
            parts = item.name.split("/")
            root = root or parts[0]
            if i > 4096 or parts[0] != root or any(p in (".", "..", "") for p in parts):
                raise ValueError("Invalid archive layout")
            if item.isdir() or len(parts) < 2 or "/".join(parts[1:-1]) != folder:
                continue
            name = parts[-1]
            if name.startswith(".") or name.lower().endswith(".pem"):
                continue
            if not item.isreg() or "\\" in name or item.size > 4 * 1024 * 1024:
                raise ValueError("Unsupported package file")
            with (target / name).open("xb") as out:
                out.write(archive.extractfile(item).read())


def github(args):
    m = re.fullmatch(
        r"github:([A-Za-z0-9_-]+)/([A-Za-z0-9_-][A-Za-z0-9_.-]*)(?:@([a-zA-Z0-9_-][a-zA-Z0-9_.-]*))?",
        args.repo,
    )
    if not m:
        raise ValueError("Use github:OWNER/REPO[@REVISION]")
    owner, repo, revision = m.groups()
    raw = fetch(
        f"https://codeload.github.com/{owner}/{repo}/tar.gz/{revision or 'HEAD'}"
    )
    with tempfile.TemporaryDirectory(prefix="loop-review-") as temp:
        path = Path(temp)
        unpack(raw, path, args.path)
        report = core("extension", "inspect", path)
        if args.digest:
            return core(
                "extension",
                "update" if args.update else "install",
                path,
                "--digest",
                args.digest,
            )
        # Keep an explicit review copy outside the provider's private state.
        if args.review:
            shutil.copytree(path, args.review)
        return dict(
            report,
            installed=False,
            source=args.repo,
            review=args.review,
            nextStep="Review the files, then use --digest with this digest to install, or --update --digest to replace a package.",
        )


def discover(args):
    matches = []
    query = args.query.casefold()
    roots = args.root or [Path.cwd() / "extensions", Path.home() / ".loop" / "packages"]
    for root in roots:
        if not root.is_dir():
            continue
        for file in [root / "loop.json", *sorted(root.glob("*/loop.json"))]:
            if not file.is_file() or file.is_symlink() or file.stat().st_size > 65536:
                continue
            try:
                doc = json.loads(file.read_bytes())
                if doc.get("schemaVersion") != 1:
                    continue
                targets = [(t["name"], t["description"]) for t in doc["targets"]]
                if query in (doc["name"] + " " + str(targets)).casefold():
                    matches.append(
                        dict(
                            name=doc["name"],
                            source=str(file.parent.absolute()),
                            targets=targets,
                        )
                    )
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                continue
    result = {"available": matches}
    try:
        result["installed"] = core("extension", "list")["extensions"]
    except (ValueError, OSError, subprocess.SubprocessError):
        result["installed"] = None
    if args.github:
        params = urllib.parse.urlencode(
            {"q": args.query + " topic:loop-extension", "per_page": 10}
        )
        data = json.loads(fetch("https://api.github.com/search/repositories?" + params))
        result["unverifiedRepositories"] = [
            "github:" + r["full_name"] for r in data["items"]
        ]
    return result


def create(args):
    cmd = args.argv
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd or not (exe := shutil.which(cmd[0])):
        raise ValueError("Supply an installed executable after --")
    if any(s.startswith("./") for s in cmd[1:]):
        raise ValueError("Use absolute paths for external files")
    target = dict(
        kind="cmd",
        name=args.name,
        program=str(Path(exe).absolute()),
        fixedArgs=cmd[1:],
        noArgs=True,
        description=args.description,
    )
    doc = dict(schemaVersion=1, name=args.name, version="1.0.0", targets=[target])
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp)
        (path / "loop.json").write_text(json.dumps(doc, indent=2) + "\n")
        report = core("extension", "inspect", path)
        args.output.mkdir()
        with (args.output / "loop.json").open("x") as out:
            out.write((path / "loop.json").read_text())
    return dict(report, directory=str(args.output), installed=False)


def main():
    parser = argparse.ArgumentParser(prog="loop")
    actions = parser.add_subparsers(dest="action", required=True)
    add = actions.add_parser("add")
    add.add_argument("repo")
    add.add_argument("--path", default="")
    add.add_argument("--review")
    add.add_argument("--digest")
    add.add_argument("--update", action="store_true")
    add.set_defaults(work=github)
    ext = actions.add_parser("extension").add_subparsers(required=True)
    find = ext.add_parser("find")
    find.add_argument("query", nargs="?", default="")
    find.add_argument("--root", action="append", type=Path)
    find.add_argument("--github", action="store_true")
    find.set_defaults(work=discover)
    new = ext.add_parser("create")
    new.add_argument("name")
    new.add_argument("--description", required=True)
    new.add_argument("--output", type=Path, required=True)
    new.set_defaults(work=create)
    argv = sys.argv[1:]
    if argv[:2] == ["extension", "create"] and "--" in argv:
        index = argv.index("--")
        args = parser.parse_args(argv[:index])
        args.argv = argv[index + 1 :]
    else:
        args = parser.parse_args(argv)
        args.argv = []
    print(json.dumps(args.work(args), indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
        tarfile.TarError,
        EOFError,
    ) as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(1)
