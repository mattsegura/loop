"""Run a fixed, locally reviewed check. Core owns queueing, timeouts and cancellation."""

import json
import subprocess
import sys
from pathlib import Path


def repository(config, name):
    path = Path(config["repositories"][name])
    if not path.is_absolute() or not path.is_dir():
        raise SystemExit("Configure the repository directory on this provider")
    return path


def summary(path):
    if not (path / ".git").exists():
        raise SystemExit("Expected a repository root")

    def git(*args):
        return subprocess.check_output(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args],
            cwd=path,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            text=True,
        ).strip()

    return {
        "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
        "revision": git("rev-parse", "--short", "HEAD"),
        "trackedChanges": len(
            git("status", "--porcelain", "-uno", "--ignore-submodules=all").splitlines()
        ),
    }


def run(config, args):
    if args == ["git"]:
        return {
            key: summary(repository(config, key)) for key in config["repositories"]
        }, 0

    checks = config["checks"]
    if args == ["jobs", "list"]:
        return {"checks": sorted(checks)}, 0
    if len(args) != 3 or args[:2] != ["jobs", "run"] or args[2] not in checks:
        raise SystemExit("Use list or run NAME with one configured check")

    check = checks[args[2]]
    argv = check["argv"]
    if not isinstance(argv, list) or not argv or not Path(argv[0]).is_absolute():
        raise SystemExit("Expected a fixed command with an absolute executable path")
    result = subprocess.run(
        argv,
        cwd=repository(config, check["repository"]),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=300,
    )
    return {"check": args[2], "exitCode": result.returncode}, int(
        result.returncode != 0
    )


if __name__ == "__main__":
    try:
        spec = json.loads(Path(__file__).with_name("checks.json").read_text())
        output, status = run(spec, sys.argv[1:])
        print(json.dumps(output))
        sys.exit(status)
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        sys.exit(
            "Check unavailable. Review provider paths, permissions, and runtime limits."
        )
