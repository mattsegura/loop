"""Exercise two actions multiplexed over one connection and restart ambiguity."""

from contextlib import ExitStack
from pathlib import Path
import runpy
import subprocess
import sys
import time

root = Path(__file__).resolve().parents[1]
Pair = runpy.run_path(str(root / "examples/proofs/check.py"))["Pair"]
sdk = runpy.run_path(str(root / "sdk/python/loop_client.py"))


def eventually(check):
    end = time.monotonic() + 10
    while not check():
        if time.monotonic() >= end:
            raise TimeoutError("fixture did not reach the expected state")
        time.sleep(0.04)


def start(pair, stack):
    process = stack.enter_context(
        subprocess.Popen(
            pair.command(
                "studio", "up", "--name", "studio", "--foreground", "--no-relay"
            ),
            cwd=pair.root,
            env=pair.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    )
    stack.callback(lambda: process.kill() if process.poll() is None else None)
    eventually(lambda: (pair.root / "studio/loop.sock").exists())
    pair.cli("studio", "status")
    return process


def check(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        daemon = start(pair, stack)
        cli = pair.cli
        cli("alex", "up", "--name", "alex", "--no-relay")
        stack.callback(cli, "alex", "down")
        cli("alex", "join", cli("studio", "invite")["ticket"], "--no-relay")
        owner = sdk["Owner"](pair.root / "studio/loop.sock", pair.root)
        caller = sdk["Loop"](pair.root / "alex/loop.sock", pair.root)
        script = pair.root / "wait.py"
        script.write_text("""import sys, time
from pathlib import Path
directory=Path(sys.argv[1])
with (directory/sys.argv[2]).open('ab') as out:
    out.write(b'x')
for _ in range(250):
    if (directory/'release').exists(): break
    time.sleep(.04)
else: raise TimeoutError
print('finished')
""")
        for name in ("stop", "keep", "write"):
            cli(
                "studio",
                "expose",
                "cmd",
                name,
                "--no-args",
                "--",
                sys.executable,
                "-ISB",
                str(script),
                str(pair.root),
                name,
            )
        cli(
            "studio",
            "allow",
            "alex",
            "--only",
            "stop,keep",
            "--max-uses",
            "5",
            "--ttl-secs",
            "120",
        )
        calls = []
        for name in ("stop", "keep"):
            p = stack.enter_context(
                subprocess.Popen(
                    pair.command("alex", "run", f"studio/{name}"),
                    env=pair.env,
                    cwd=pair.root,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            )
            calls.append(p)
            stack.callback(lambda p=p: p.kill() if p.poll() is None else None)
            eventually(lambda: (pair.root / name).exists())
        owner.manage("alex", "stop", "revoke")
        assert calls[0].wait(timeout=5) != 0
        assert calls[1].poll() is None
        (pair.root / "release").touch()
        body, _ = calls[1].communicate(timeout=5)
        assert calls[1].returncode == 0 and b"finished" in body
        print("PASS active revocation stopped only the selected action", flush=True)
        (pair.root / "release").unlink()
        offer = owner.publish("alex", "write")["offer"]

        def submit():
            return caller.ask("studio", "write", offer, "interrupted", text="synthetic")

        ticket = submit()["ticket"]
        owner.approve(ticket, uses=3, seconds=120)
        eventually(lambda: (pair.root / "write").exists())
        daemon.kill()
        daemon.wait(timeout=4)
        (pair.root / "release").touch()
        cli("studio", "up", "--no-relay")
        stack.callback(cli, "studio", "down")
        assert caller.status("studio", "write", "interrupted")["status"] == "unknown"
        assert submit()["status"] == "unknown"
        assert owner.review(ticket)["existingGrant"]["remaining"] == 2
        assert (pair.root / "write").read_bytes() == b"x"
        print(
            "PASS provider killed after effect, unknown receipt, retained debit and no replay"
        )


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
