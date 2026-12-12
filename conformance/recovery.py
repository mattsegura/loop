"""Crash and network-change checks on isolated, direct-only synthetic identities."""
from contextlib import ExitStack
from pathlib import Path
import argparse
import json
import runpy
import socket
import subprocess
import time

helpers = runpy.run_path(str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py"))
Pair, require = helpers["Pair"], helpers["require"]


def wait_until(test, seconds=8):
    end = time.monotonic() + seconds
    while not test():
        require(time.monotonic() < end, "Timed out waiting for fixture")
        time.sleep(0.04)


def crash(pair):
    # Own the foreground child explicitly. Never signal a PID read from disk.
    node = "studio"
    effect = pair.root / "effect"
    with subprocess.Popen(pair.command(node, "up", "--foreground", "--no-relay"),
                          cwd=pair.root, env=pair.env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as provider:
        try:
            wait_until(lambda: (pair.root / node / "loop.sock").exists())
            pair.cli(node, "expose", "cmd", "write", "--no-args", "--", "/bin/sh", "-c",
                     'printf x >> "$1"; exec /bin/sleep 1', "test", str(effect))
            request = pair.command(node, "run", "--operation-id", "once", "local/write")
            with subprocess.Popen(request, cwd=pair.root, env=pair.env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as call:
                try:
                    wait_until(lambda: effect.exists() and effect.read_bytes() == b"x")
                    provider.kill()
                    provider.wait(timeout=5)
                    require(call.wait(timeout=6) != 0, "Interrupted call reported success")
                finally:
                    if call.poll() is None:
                        call.kill()
        finally:
            if provider.poll() is None:
                provider.kill()
    pair.cli(node, "up", "--no-relay")
    pair.stack.callback(pair.cli, node, "down")
    require(pair.cli(node, "receipt", "once")["status"] == "unknown", "Lost uncertain outcome")
    pair.cli(node, "run", "--operation-id", "once", "local/write", deny=True)
    require(effect.read_bytes() == b"x", "Repeated side effect")
    print("PASS crash after write, uncertain receipt and duplicate rejection")


def changed_address(pair):
    for name in ("studio", "alex"):
        pair.cli(name, "up", "--name", name, "--no-relay")
        pair.stack.callback(pair.cli, name, "down")
    pair.cli("studio", "expose", "cmd", "ready", "--no-args", "--", "/bin/echo", "ok")
    ticket = pair.cli("studio", "invite")["ticket"]
    pair.cli("alex", "join", ticket, "--no-relay")
    pair.cli("studio", "allow", "alex", "--only", "ready")
    pair.cli("alex", "run", "studio/ready")
    pair.cli("studio", "down")
    state = pair.root / "studio/state.json"
    def ports():
        return {int(a.rsplit(":", 1)[1]) for a in json.loads(state.read_bytes())["sockets"]
                if a.startswith("0.0.0.0:")}

    previous = ports()
    require(previous, "Missing persisted IPv4 listener")
    for port in previous:
        blocker = pair.stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        blocker.bind(("127.0.0.1", port))
    pair.cli("studio", "up", "--no-relay")
    require(ports() and previous.isdisjoint(ports()), "Occupied listener was not replaced")
    # The provider knows the caller's address. A reverse dial refreshes the caller's
    # hints without obtaining reciprocal permission. Drop the connection to test disk.
    pair.cli("studio", "map", "--peer", "alex")
    pair.cli("alex", "down")
    pair.cli("alex", "up", "--no-relay")
    pair.cli("alex", "run", "studio/ready")
    print("PASS occupied UDP port, authenticated refresh, cold reconnect")


def incomplete_identity(pair):
    node = "studio"
    root = pair.root / node
    pair.cli(node, "up", "--name", node, "--no-relay")
    try:
        pair.cli(node, "expose", "cmd", "ready", "--no-args", "--", "/bin/echo", "ok")
        key = root / "device.key"
        key.chmod(0o640)
        report = pair.cli(node, "doctor", deny=True)
        require(not report["keyPrivate"] and key.stat().st_mode & 0o040, "Unexpected repair")
        report = pair.cli(node, "doctor", "--fix")
        require(report["keyPermissionsRepaired"] and not key.stat().st_mode & 0o077,
                "Permission repair failed")
    finally:
        pair.cli(node, "down")
    key.rename(root / "held")
    pair.cli(node, "up", "--foreground", "--no-relay", deny=True)
    require(not key.exists(), "A missing identity was silently replaced")
    (root / "held").rename(key)
    (root / "provider_receipts.json").write_text('{"version":999}')
    pair.cli(node, "up", "--foreground", "--no-relay", deny=True)
    print("PASS explicit permission repair, missing identity and unknown ledger refusal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--loop", required=True, type=Path)
    args = parser.parse_args()
    for check in (crash, changed_address, incomplete_identity):
        with ExitStack() as stack:
            check(Pair(stack, args.loop.resolve()))
