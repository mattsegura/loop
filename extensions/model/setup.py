"""Discover local GGUF files and prepare a dedicated, initially private provider."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

PACKAGE = Path(__file__).resolve().parent


def candidates(roots):
    found = set()
    for root in roots:
        if not root.is_dir():
            continue
        for directory, _, files in os.walk(root):
            for name in files:
                path = Path(directory) / name
                if path.suffix != ".gguf" or not path.is_file():
                    continue
                with path.open("rb") as stream:
                    if stream.read(4) == b"GGUF":
                        found.add(path.resolve())
    return sorted(found)


def prepare_package(directory, bound, model, paths, fingerprint):
    shutil.copyfile(PACKAGE / "adapter.py", directory / "adapter.py")
    manifest = json.loads((PACKAGE / "loop.json").read_text())
    manifest["files"].append("authority.json")
    policy = dict(
        isolation="sandbox",
        sources=dict(model=str(model)),
        fingerprint=fingerprint,
        bound=bound,
        worker=dict(
            dailyAttempts=100,
            binary=str(paths["BIN"]),
            libraries=[str(v) for k, v in paths.items() if k != "BIN"],
        ),
    )
    (directory / "authority.json").write_text(json.dumps(policy, sort_keys=True))
    if bound:
        manifest["targets"][0].update(
            name="model.complete",
            capability=dict(
                inputs={"stdin": "UTF-8 prompt, 1–4096 bytes"},
                outputs={"stdout": "UTF-8 completion, up to 256 tokens"},
                effect="readOnly",
                safeToRetry=False,
            ),
        )
    (directory / "loop.json").write_text(json.dumps(manifest))
    return directory


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--loop", default="loop")
    p.add_argument("--dir", type=Path, default=Path.home() / ".loop-offline")
    p.add_argument("--scan", type=Path, action="append")
    p.add_argument("--model", type=Path)
    p.add_argument("--name", default="inference")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--no-relay", action="store_true")
    p.add_argument(
        "--bind-ttl-secs", type=int, help="Create an owner network for model.complete"
    )
    args = p.parse_args()
    bound = args.bind_ttl_secs is not None
    if bound and not 1 <= args.bind_ttl_secs <= 86400:
        p.error("Use a model Bind lasting 1–86400 seconds")
    directory = args.dir.absolute()

    def cli(*argv):
        proc = subprocess.run(
            [args.loop, "--dir", directory, "--json", *argv],
            timeout=40,
            capture_output=True,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode:
            raise ValueError(
                f"Core {argv[0]} failed. Use a matching development build."
            )
        return json.loads(proc.stdout)

    roots = args.scan or [
        Path.home() / "Models",
        Path.home() / ".lmstudio/models",
        Path.home() / ".cache/huggingface/hub",
    ]
    choices = [args.model.resolve(strict=True)] if args.model else candidates(roots)
    plan = dict(
        directory=str(directory),
        candidates=[str(path) for path in choices],
        applied=False,
    )
    if len(choices) != 1:
        if args.apply:
            raise ValueError("Choose a single compatible GGUF file with --model")
        print(json.dumps(plan))
        return
    adapter = runpy.run_path(str(PACKAGE / "adapter.py"))
    plan["runtime"] = str(adapter["runtime"]()["BIN"])
    with tempfile.TemporaryDirectory() as tmp:
        paths = adapter["runtime"]()
        package = prepare_package(
            Path(tmp),
            bound,
            choices[0],
            paths,
            adapter["fingerprint"](choices[0], paths),
        )
        plan.update(
            isolation="sandbox",
            dailyAttempts=100,
            model=str(choices[0]),
            libraries=[str(v) for k, v in paths.items() if k != "BIN"],
        )
        digest = cli("extension", "inspect", package)["digest"]
        plan.update(digest=digest, alreadyExists=directory.exists())
        if bound:
            plan.update(action="model.complete", bindTtlSecs=args.bind_ttl_secs)
        if args.apply:
            if directory.exists():
                raise ValueError(
                    "Use a new directory. Existing identities are never overwritten."
                )
            directory.mkdir(mode=0o700)
            cli("up", "--name", args.name, *(["--no-relay"] if args.no_relay else []))
            try:
                if bound:
                    cli("network", "create")
                    cli(
                        "network",
                        "bind",
                        "model",
                        "local",
                        "--ttl-secs",
                        str(args.bind_ttl_secs),
                    )
                result = cli("extension", "install", package, "--digest", digest)
                if result["grants"] or result["installed"] != "model":
                    raise ValueError("Unexpected provider registration")
                plan.update(
                    applied=True, endpointId=cli("status")["endpointId"], grants=[]
                )
            except Exception:
                cli("down")
                raise
    print(json.dumps(plan, indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        sys.exit(str(e))
