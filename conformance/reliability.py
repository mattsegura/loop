"""Direct-only release checks. Every worker owns disposable, isolated identities."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import subprocess
import sys
import threading
import time

helpers = runpy.run_path(str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py"))
Pair, require = helpers["Pair"], helpers["require"]


@contextmanager
def monitored_daemon(pair, node):
    """Own a foreground process so measurements never need PID discovery."""
    with subprocess.Popen(
        pair.command(node, "up", "--name", node, "--no-relay", "--foreground"),
        cwd=pair.root, env=pair.env, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            deadline = time.monotonic() + 10
            while not (pair.root / node / "loop.sock").exists():
                require(process.poll() is None, f"{node} failed to start")
                require(time.monotonic() < deadline, f"{node} socket timeout")
                time.sleep(0.03)
            pair.cli(node, "status")
            yield process
        finally:
            if process.poll() is None:
                try:
                    pair.cli(node, "down")
                    process.wait(timeout=5)
                finally:
                    if process.poll() is None:
                        process.kill()


def resources(process):
    require(process.poll() is None, "Measured daemon stopped")
    pid = str(process.pid)
    if sys.platform == "linux":
        root = Path("/proc") / pid
        rss = next(int(row.split()[1]) for row in (root / "status").read_text().splitlines()
                   if row.startswith("VmRSS:"))
        files = len(list((root / "fd").iterdir()))
    else:
        rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", pid], timeout=5))
        fields = subprocess.check_output(
            ["lsof", "-nP", "-a", "-p", pid, "-Ff"], text=True, timeout=8
        )
        # Exclude cwd, executable and memory mappings.
        files = sum(line.startswith("f") and line[1:].isdigit() for line in fields.splitlines())
    require(process.poll() is None and rss > 0 and files > 0, "Invalid daemon metrics")
    return {"pid": process.pid, "rssKiB": rss, "openFiles": files}


def soak(pair, seconds, interval, worker, log):
    with ExitStack() as stack:
        processes = {node: stack.enter_context(monitored_daemon(pair, node))
                     for node in ("studio", "alex")}
        start = time.monotonic()
        next_sample = start
        latencies = []
        while True:
            before = time.monotonic()
            pair.cli("alex", "run", "studio/ready")
            now = time.monotonic()
            latencies.append((now - before) * 1000)
            if now >= next_sample or now - start >= seconds:
                sample = {
                    "worker": worker, "timestamp": time.time(),
                    "elapsedSecs": round(now - start, 3),
                    "calls": len(latencies),
                    "meanLatencyMs": round(sum(latencies) / len(latencies), 3),
                    "maxLatencyMs": round(max(latencies), 3),
                    "diskBytes": sum(f.stat().st_size for f in pair.root.rglob("*")
                                     if f.is_file() and not f.is_symlink()),
                    "daemons": {node: resources(p) for node, p in processes.items()},
                }
                log(sample)
                latencies.clear()
                next_sample = now + interval
            if now - start >= seconds:
                break
            time.sleep(max(0, min(5, next_sample - time.monotonic(),
                                  start + seconds - time.monotonic())))
        pair.cli("studio", "revoke", "alex")
        require(not pair.cli("alex", "map")["targets"], "Revoked target remained visible")


def exercise(binary, restarts, seconds, interval, worker, log):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        with ExitStack() as running:
            for node in ("studio", "alex"):
                pair.cli(node, "up", "--name", node, "--no-relay")
                running.callback(pair.cli, node, "down")
            pair.cli("studio", "expose", "cmd", "ready", "--no-args", "--", "/bin/echo", "ready")
            ticket = pair.cli("studio", "invite")["ticket"]
            pair.cli("alex", "join", ticket, "--no-relay")
            pair.cli("studio", "allow", "alex", "--only", "ready")
            pair.cli("alex", "run", "studio/ready")
            for _ in range(restarts):
                pair.cli("studio", "down")
                pair.cli("studio", "up", "--no-relay")
                pair.cli("alex", "run", "studio/ready")
            if not seconds:
                pair.cli("studio", "revoke", "alex")
                require(not pair.cli("alex", "map")["targets"], "Revoked target remained visible")
        if seconds:
            soak(pair, seconds, interval, worker, log)
        return restarts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--loop", required=True, type=Path)
    parser.add_argument("--restarts", type=int, default=10)
    parser.add_argument("--workers", type=int, default=1, choices=range(1, 9))
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--sample-secs", type=int, default=60)
    parser.add_argument("--metrics", type=Path, help="New JSON Lines file (default: stdout)")
    args = parser.parse_args()
    require(args.restarts >= 0 and args.seconds >= 0 and args.sample_secs > 0, "Invalid limits")
    require(not args.metrics or args.seconds > 0, "Use --seconds with --metrics")
    base, extra = divmod(args.restarts, args.workers)
    lock = threading.Lock()
    with ExitStack() as stack:
        output = stack.enter_context(args.metrics.open("x")) if args.metrics else sys.stdout

        def log(sample):
            with lock:
                print(json.dumps(sample, separators=(",", ":")), file=output, flush=True)

        with ThreadPoolExecutor(args.workers) as pool:
            jobs = [pool.submit(exercise, args.loop.resolve(), base + (i < extra), args.seconds,
                                args.sample_secs, i, log) for i in range(args.workers)]
            count = sum(job.result() for job in jobs)
            print(f"PASS {count} restarts across {args.workers} pairs, {args.seconds}s soak",
                  file=sys.stderr)


if __name__ == "__main__":
    main()
