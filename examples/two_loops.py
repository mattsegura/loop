"""Open two disposable Loop dashboards, or verify the same flow without a browser."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import secrets
import sys
import time
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
fixtures = runpy.run_path(str(ROOT / "conformance/console.py"))
Pair, Session = fixtures["Pair"], fixtures["Session"]


def demo(binary, check):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        for name in ("studio", "alex"):
            cli(name, "up", "--name", name, "--no-relay")
            stack.callback(cli, name, "down")
            cli(name, "home", "--name", name.title() + " Loop")
        cli("alex", "join", cli("studio", "invite")["ticket"], "--no-relay")
        studio = cli("studio", "status")["endpointId"]
        alex = cli("alex", "status")["endpointId"]
        cli("studio", "requests", "receive", alex, "on")
        cli(
            "studio",
            "expose",
            "cmd",
            "build-status",
            "--manual",
            "--no-args",
            "--",
            "/bin/echo",
            "Build 42 passed",
        )
        sender = Session(pair, "alex", "--minutes", "15")
        owner = Session(pair, "studio", "--minutes", "15")
        if check:
            key = secrets.token_hex(16)
            pending = sender.api(
                "ask-person", peer=studio, id=key, text="Did the build pass?"
            )
            ticket = pending["ticket"]
            assert pending["status"] == "waiting"
            assert owner.api("review", ticket=ticket)["peer"] == alex
            owner.api("reply", ticket=ticket, text="Yes, build 42 passed.")
            owner.api(
                "follow-up",
                ticket=ticket,
                target="build-status",
                revision=owner.api("snapshot")["revision"],
            )
            answer = sender.api("person-status", peer=studio, id=key)
            assert (
                answer["status"] == "replied"
                and answer["followUp"]["target"] == "build-status"
            )
            cli("alex", "run", "studio/build-status", deny=True)
            print(
                "PASS two private browser sessions, question, manual reply and follow-up without a grant"
            )
            return
        print(
            "Opening Alex and Studio in private local dashboards. Keep both URLs private."
        )
        print("1. In Alex, ask Studio whether the build passed.")
        print("2. In Studio, open Inbox, reply and offer build-status.")
        print("3. In Alex, open Activity, check the reply and request the new action.")
        print(
            "These dashboards have local owner authority. Press Ctrl+C to end the demo."
        )
        for session in (sender, owner):
            if not webbrowser.open_new_tab(session.url):
                raise RuntimeError(
                    "No browser is available. Run with --check for the automated exercise."
                )
        try:
            time.sleep(15 * 60)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loop", type=Path, default=ROOT / "target/release/loop")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.check and not sys.stdin.isatty():
        parser.error("Use --check for unattended verification")
    demo(args.loop.resolve(strict=True), args.check)
