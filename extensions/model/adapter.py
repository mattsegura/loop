# Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
"""Single offline completion worker. Owner setup runs separately, never via Loop."""

import hashlib
import json
import os
import platform
import signal
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

BASE = Path(__file__).resolve().parent
BREW = Path("/opt/homebrew" if platform.machine() == "arm64" else "/usr/local")
INPUT, OUTPUT, DAILY, DAY = 4096, 16384, 100, 86400


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def runtime():
    require(sys.platform == "darwin", "macOS sandbox required")
    opt = BREW / "opt"
    paths = {
        "BIN": "llama.cpp/bin/llama-completion",
        "LLAMA": "llama.cpp/lib",
        "GGML": "ggml/lib",
        "BACKENDS": "ggml/libexec",
        "SSL": "openssl@4/lib" if (opt / "openssl@4/lib").is_dir() else "openssl@3/lib",
        "OMP": "libomp/lib",
    }
    for key, rel in paths.items():
        path = (opt / rel).resolve(strict=True)
        require(BREW / "Cellar" in path.parents, "Unexpected runtime path")
        paths[key] = path
    return paths


def fingerprint(model, paths):
    require(model.is_file() and model.suffix == ".gguf", "Expected regular .gguf file")
    h = hashlib.sha256(b"loop.native.inference.v1")
    for path in paths.values():
        h.update(os.fsencode(path) + b"\0")
    for path in (paths["BIN"], model):
        with path.open("rb") as src:
            if path == model:
                require(src.read(4) == b"GGUF", "Invalid GGUF header")
                src.seek(0)
            while block := src.read(131072):
                h.update(block)
    return h.hexdigest()


def check_provider(limits, now, *, bound=False):
    # Only the trusted launcher can inspect the daemon before confinement.
    require(
        limits["package"] == "model"
        and limits["action"] == ("model.complete" if bound else "complete")
        and (now < limits["binding"] if bound else limits["binding"] is None)
        and 0 <= limits["maxRemaining"] <= DAILY
        and limits["lastExpiry"] <= now + DAY,
        "Dedicated bounded provider required",
    )


def validate_prompt(prompt):
    require(
        0 < len(prompt) <= INPUT and prompt.decode().strip() and b"\0" not in prompt,
        "Expected a UTF-8 prompt of 1–4096 bytes",
    )


def validate_output(output):
    require(
        len(output) <= OUTPUT
        and all(
            c in "\t\n\r" or unicodedata.category(c) != "Cc" for c in output.decode()
        ),
        "Invalid worker output",
    )


def complete(model, paths, prompt):
    # The daemon confines both processes before Python starts. macOS
    # rejects a second sandbox_init call inside an existing sandbox.
    cmd = [
        paths["BIN"],
        "-m",
        model,
        "-f",
        "/dev/stdin",
        "--device",
        "none",
        "-ngl",
        "0",
        "-t",
        "2",
        "-c",
        "8192",
        "-n",
        "256",
        "--no-display-prompt",
        "--no-conversation",
        "--no-escape",
        "--simple-io",
        "--no-warmup",
    ]
    # llama-completion also suppresses generated stdout with --log-disable.
    # Discard diagnostics on stderr instead.
    with subprocess.Popen(
        cmd,
        env={},
        cwd="/",
        close_fds=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as child:
        try:
            child.stdin.write(prompt)
            child.stdin.close()
            output = child.stdout.read(OUTPUT + 1)
            validate_output(output)
            require(child.wait() == 0, "Worker failed")
            return output
        finally:
            if child.poll() is None:
                child.kill()


def serve(prompt):
    validate_prompt(prompt)
    policy = json.loads((BASE / "authority.json").read_text())
    worker = policy["worker"]
    require(
        policy["isolation"] == "sandbox" and worker["dailyAttempts"] == DAILY,
        "Unexpected isolation or limits",
    )
    check_provider(
        json.loads(os.environ["LOOP_SINGLE_ACTION_LIMITS"]),
        int(time.time()),
        bound=policy["bound"],
    )
    model = Path(policy["sources"]["model"])
    paths = {"BIN": Path(worker["binary"])}
    paths.update({str(i): Path(v) for i, v in enumerate(worker["libraries"])})
    require(
        fingerprint(model, paths) == policy["fingerprint"], "Runtime or model changed"
    )
    return complete(model, paths, prompt)


def timed_out(*_):
    raise TimeoutError("Completion deadline exceeded")


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["run"]:
        try:
            signal.signal(signal.SIGALRM, timed_out)
            signal.alarm(59)
            sys.stdout.buffer.write(serve(sys.stdin.buffer.read(INPUT + 1)))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            sys.exit(
                "Offline completion unavailable. Check input, provider setup and budget."
            )
    else:
        sys.exit("Use setup.py to initialize a dedicated provider")
