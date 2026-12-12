"""Exercise a Loop extension on two disposable nodes without using a real identity."""

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path


def check(binary, root):
    env = dict(PATH=os.environ["PATH"], HOME=str(root), TMPDIR=str(root))
    package = root / "weather"
    package.mkdir()
    for name in ("loop.json", "station.py", "station.json"):
        shutil.copyfile(Path(__file__).with_name(name), package / name)

    def loop(node, *args, denied=None):
        result = subprocess.run(
            [binary, "--dir", root / node, "--json", *args],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        # Avoid printing the join ticket or any other command arguments.
        if not result.stdout:
            raise RuntimeError(
                f"{node} {args[0]} returned no JSON (exit {result.returncode})"
            )
        reply = json.loads(result.stdout)
        if denied:
            if (
                result.returncode <= 0
                or reply.get("stdout")
                or denied not in (reply.get("error") or "").lower()
            ):
                raise RuntimeError(f"{args[1]} expected {denied}, got {reply}")
        elif result.returncode:
            raise RuntimeError(f"{node} {args[0]} failed (exit {result.returncode})")
        return reply

    def install(action):
        digest = loop("station", "extension", "inspect", package)["digest"]
        loop("station", "extension", action, package, "--digest", digest)

    def grant():
        loop("station", "allow", "reader", "--only", "temperature")

    def verify(expected):
        targets = loop("reader", "map", "--peer", "station")["targets"]
        if [item["target"] for item in targets] != ["station/temperature"]:
            raise RuntimeError("Expected only station/temperature in discovery")
        value = loop("reader", "run", "station/temperature")["stdout"].strip()
        if value != expected:
            raise RuntimeError(f"Expected {expected}, received {value}")
        loop("reader", "run", "station/diagnostics", denied="access denied")
        print(f"PASS station/temperature = {value}, diagnostics hidden and denied")

    with ExitStack() as cleanup:
        for node in ("station", "reader"):
            loop(node, "up", "--name", node, "--no-relay")
            cleanup.callback(loop, node, "down")
        install("install")
        if (
            loop("station", "run", "local/diagnostics")["stdout"].strip()
            != "Battery 83%"
        ):
            raise RuntimeError("Provider diagnostics failed")
        ticket = loop("station", "invite")["ticket"]
        loop("reader", "join", ticket, "--name", "reader", "--no-relay")
        loop("reader", "run", "station/temperature", denied="access denied")
        print("PASS pairing alone gives no access")
        grant()
        verify("21 C")
        loop("reader", "down")
        loop("reader", "up", "--name", "reader", "--no-relay")
        verify("21 C")
        print("PASS caller restart preserves access")

        manifest = package / "loop.json"
        revision = json.loads(manifest.read_text())
        revision["version"] = "2.0.0"
        manifest.write_text(json.dumps(revision))
        (package / "station.json").write_text('{"celsius": 25, "batteryPercent": 82}')
        install("update")
        loop("reader", "run", "station/temperature", denied="access denied")
        print("PASS update requires a new grant")
        grant()
        verify("25 C")
        loop("station", "extension", "remove", "weather")
        loop("reader", "run", "station/temperature", denied="not exposed")
        install("install")
        loop("reader", "run", "station/temperature", denied="access denied")
        print("PASS removal and reinstall clear access")
        grant()
        verify("25 C")
        loop("station", "revoke", "reader")
        loop("reader", "run", "station/temperature", denied="revoked")
        print("PASS revoked peer cannot invoke")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loop", default="loop", help="Loop executable")
    binary = shutil.which(parser.parse_args().loop)
    if not binary:
        parser.error("Provide --loop /path/to/loop")
    with tempfile.TemporaryDirectory(prefix="lp-", dir="/tmp") as tmp:
        check(Path(binary).resolve(), Path(tmp).resolve())
