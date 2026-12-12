"""Bounded SSH proof. The Loop command supplies all arguments and ignores stdin."""

import re
import shlex
import subprocess
import time

# The remote process creates no executable files or services. A forced terminal
# delivers SIGHUP when the local SSH provider is killed. A deadline limits work
# even if the terminal disconnect cannot be detected.
WORKER = """
import hashlib, os, pathlib, sys, time
marker = pathlib.Path(sys.argv[1])
data = hashlib.sha256(b"loop synthetic compute").digest()
end = time.monotonic() + 22
data = hashlib.pbkdf2_hmac("sha256", data, b"loop", 30000)
marker.write_text(str(os.getpid()))
while time.monotonic() < end:
    data = hashlib.pbkdf2_hmac("sha256", data, b"loop", 30000)
    time.sleep(0.05)
print(data.hex())
"""


GPU_WORKER = """
import os, pathlib, sys, time
import torch
if not torch.cuda.is_available():
    sys.exit("CUDA is required")
marker = pathlib.Path(sys.argv[1])
matrix = torch.eye(512, device="cuda")
result = matrix @ matrix
torch.cuda.synchronize()
if not result.is_cuda or result[0,0].item() != 1.0:
    sys.exit("CUDA matrix check failed")
# Only a completed GPU kernel can publish the liveness marker.
marker.write_text(str(os.getpid()))
end = time.monotonic() + 22
while time.monotonic() < end:
    result = result @ matrix
    torch.cuda.synchronize()
    time.sleep(0.05)
"""


def compute(pair, host, *, gpu=False):
    ssh = [
        "/usr/bin/ssh",
        "-n",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ControlPath=none",
    ]

    def remote(cmd):
        result = subprocess.run(
            [*ssh, "-T", host, cmd], text=True, capture_output=True, timeout=10
        )
        if result.returncode:
            raise RuntimeError("Remote proof check failed")
        return result.stdout.strip()

    if gpu:
        status = remote(
            "if command -v nvidia-smi >/dev/null && timeout 4 nvidia-smi -L 2>/dev/null | grep -q '^GPU '; then echo ready; else echo unavailable; fi"
        )
        if status != "ready":
            raise RuntimeError(
                "GPU proof blocked: no visible NVIDIA compute device. No CPU fallback."
            )
    kind = "GPU" if gpu else "CPU"
    root = remote("umask 077; mktemp -d /tmp/loop-proof.XXXXXXXXXX")
    if not re.fullmatch(r"/tmp/loop-proof\.[A-Za-z0-9]{10}", root):
        raise RuntimeError("Invalid remote test directory")
    marker = root + "/worker"
    pair.stack.callback(remote, f"rm -f {marker} && rmdir {root}")

    def alive():
        return (
            remote(
                f'if [ -s {marker} ] && kill -0 "$(cat {marker})" 2>/dev/null; then echo active; else echo stopped; fi'
            )
            == "active"
        )

    pair.pair("compute")
    fixed = shlex.join(
        [
            "timeout",
            "25s",
            "nice",
            "-n",
            "15",
            "/usr/bin/python3",
            "-IBu" if gpu else "-ISBu",
            "-c",
            GPU_WORKER if gpu else WORKER,
            marker,
        ]
    )
    pair.cli(
        "studio",
        "add",
        "compute.job",
        "--desc",
        f"Run a single bounded {kind} workload",
        "--",
        *ssh,
        "-tt",
        host,
        fixed,
    )
    pair.grant("compute.job", 1)
    op = "proof" + kind.lower()
    cmd = pair.command("alex", "run", "--operation-id", op, "compute.job")
    with subprocess.Popen(
        cmd,
        env=pair.env,
        cwd=pair.root,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as client:
        deadline = time.monotonic() + 12
        while client.poll() is None and time.monotonic() < deadline:
            if alive():
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Expected a live remote worker")
        receipt = pair.cli("alex", "receipt", op, "--provider")
        if receipt["status"] != "dispatching":
            raise RuntimeError("Expected a dispatching receipt")
        print(f"Remote {kind} work started, provider receipt dispatching", flush=True)
        started = time.monotonic()
        response = pair.cli("alex", "cancel", op)
        if not response.get("cancelRequested"):
            raise RuntimeError("Provider did not acknowledge the stop request")
        if client.wait(timeout=5) == 0:
            raise RuntimeError("Interrupted command appeared successful")
        for _ in range(3):
            if not alive():
                break
        else:
            raise RuntimeError("Remote task did not stop")
        elapsed = time.monotonic() - started
        record = pair.cli("alex", "receipt", op, "--provider")
        final = record["status"]
        if record["receipt"]["exitCode"] != 130:
            raise RuntimeError("Expected the provider to record an interrupted process")
        print(
            "Remote process stopped in",
            round(elapsed, 2),
            "s, provider outcome",
            final,
            flush=True,
        )
        if final not in ("unknown", "failed", "cancelled") or elapsed >= 15:
            raise RuntimeError("Unexpected cancellation outcome")
        pair.cli("alex", "run", "compute.job", deny=True)
