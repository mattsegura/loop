"""Opt-in release tests for real device discovery and large synthetic tool lists."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import time

helpers = runpy.run_path(str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py"))
Pair, require = helpers["Pair"], helpers["require"]


def tools(pair, count):
    pair.pair("reserved")
    for start in range(0, count, 64):
        directory = pair.root / f"batch{start}"
        directory.mkdir()
        targets = [dict(name=f"sample{i}", description="Synthetic", kind="cmd",
                        program="/bin/echo", noArgs=True)
                   for i in range(start, min(start+64, count))]
        package = dict(schemaVersion=1, name=directory.name, version="1", targets=targets)
        (directory / "loop.json").write_text(json.dumps(package))
        pair.cli("studio", "add", str(directory))
    start = time.monotonic()
    result = pair.cli("alex", "map", "--peer", "studio")
    require(len(result["targets"]) == count and
            {t["name"] for t in result["targets"]} == {f"sample{i}" for i in range(count)},
            "Incomplete map")
    print(f"PASS {count} tools in {time.monotonic()-start:.2f}s", flush=True)


def devices(pair, count):
    pair.env["TOKIO_WORKER_THREADS"] = "2"
    for i in range(count):
        name = f"node{i}"
        pair.cli(name, "up", "--name", name, "--no-relay")
        pair.stack.callback(pair.cli, name, "down")
        if i:
            pair.cli(name, "expose", "cmd", "ready", "--no-args", "--", "/bin/echo", "ok")
            ticket = pair.cli(name, "invite")["ticket"]
            pair.cli("node0", "join", ticket, "--no-relay")
            pair.cli(name, "allow", "node0", "--only", "ready")
    start = time.monotonic()
    data = pair.cli("node0", "map")
    require(len(data["machines"]) == count and all(m["online"] for m in data["machines"])
            and len(data["targets"]) == count-1, "Missing device or unexpected grant")
    print(f"PASS {count} devices in {time.monotonic()-start:.2f}s", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--loop", type=Path, required=True)
    parser.add_argument("--tools", type=int, default=0)
    parser.add_argument("--devices", type=int, default=0)
    args = parser.parse_args()
    require(0 <= args.tools <= 10000 and 0 <= args.devices <= 100
            and args.tools + args.devices > 0, "Select up to 100 devices and 10000 tools")
    for test, count in ((tools, args.tools), (devices, args.devices)):
        if count:
            with ExitStack() as stack:
                test(Pair(stack, args.loop.resolve()), count)
