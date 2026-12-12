"""Drive the real terminal owner dashboard against a synthetic sender on Unix."""

from contextlib import ExitStack
from pathlib import Path
import fcntl
import os
import pty
import runpy
import select
import struct
import subprocess
import sys
import termios
import time

pairing = runpy.run_path(str(Path(__file__).with_name("request_lifecycle.py")))


def exercise(binary):
    with pairing["fixture"](binary) as (pair, owner, caller, _), ExitStack() as stack:
        initial = caller.offers("studio")
        question = caller.ask_person("studio", "terminal-test", "Is the build ready?")
        master, slave = pty.openpty()
        stack.callback(os.close, master)
        stack.callback(os.close, slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 14, 48, 0, 0))
        proc = stack.enter_context(
            subprocess.Popen(
                [binary, "--dir", pair.root / "studio", "ui", "--no-relay"],
                env=dict(pair.env, TERM="xterm-256color"),
                cwd=pair.root,
                stdin=slave,
                stdout=slave,
                stderr=slave,
            )
        )
        stack.callback(lambda: proc.kill() if proc.poll() is None else None)

        def wait_for(fragment):
            start = time.monotonic()
            screen = b""
            while time.monotonic() - start < 6:
                if select.select([master], [], [], 0.2)[0]:
                    screen = (screen + os.read(master, 65536))[-65536:]
                if fragment.encode() in screen:
                    return
                if proc.poll() is not None:
                    break
            raise AssertionError("Terminal did not show " + fragment)

        def key(value):
            os.write(master, value.encode())

        wait_for("studio")
        key("P")
        wait_for("r Reply")
        key("syT")
        time.sleep(0.1)
        assert owner.review(question["ticket"])["status"] == "waiting"
        key("r")
        wait_for("Enter Review")
        answer = "Yes, build 42 passed ✓"
        key("\x1b[200~" + answer + "\x1b[201~")
        wait_for("build 42")
        key("\r")
        # The terminal redraws only changed cells in "Send". The edit
        # hint is new on the review screen and appears in one write.
        wait_for("e Edit")
        key("y")
        result = pairing["wait_for"](
            lambda: caller.person_status("studio", "terminal-test"),
            lambda row: row["status"] == "replied",
        )
        assert result["result"] == answer
        assert caller.offers("studio") == initial
        pair.cli("alex", "run", "studio/echo", deny=True)
        time.sleep(0.2)
        key("q")
        # A PTY can block restoration of the alternate screen when the
        # parent stops consuming frames after the sender sees the result.
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                os.read(master, 65536)
        assert proc.wait(timeout=1) == 0
        print(
            "PASS real 48 × 14 terminal, no accidental approval, Unicode paste, reviewed reply and exit"
        )


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve())
