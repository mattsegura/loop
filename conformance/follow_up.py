"""Synthetic fixed-action follow-up to a human answer, with no implicit access."""

from contextlib import ExitStack
from pathlib import Path
import runpy
import sys


CORE = Path(__file__).resolve().parents[1]
Pair = runpy.run_path(str(CORE / "examples/proofs/check.py"))["Pair"]
sdk = runpy.run_path(str(CORE / "sdk/python/loop_client.py"))


def main(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        pair.pair("fixture")
        owner = sdk["Owner"](pair.root / "studio/loop.sock", pair.root)
        caller = sdk["Loop"](pair.root / "alex/loop.sock", pair.root)
        owner.receive("alex", True)
        target = "fixture.summary"
        cli(
            "studio",
            "expose",
            "cmd",
            "@person",
            "--no-args",
            "--",
            "/bin/cat",
            deny=True,
        )
        cli("studio", "expose", "cmd", target, "--no-args", "--", "/bin/cat")
        ticket = caller.ask_person("studio", "summary", "Can I get a report?")["ticket"]
        command = ("studio", "requests", "follow-up", ticket, target)
        cli(*command, deny=True)
        assert not caller.offers("studio")["offers"]
        owner.reply(ticket, "Green")
        linked = cli(*command)["followUp"]
        assert linked["target"] == target
        assert owner.follow_up(ticket, target)["followUp"] == linked
        assert owner.review(ticket)["followUp"] == linked
        assert caller.offers("studio")["offers"] == [linked]
        receipt = caller.person_status("studio", "summary")
        assert receipt["followUp"] == linked and receipt["result"] == "Green"
        cli("alex", "run", "studio/" + target, deny=True)
        scoped = pair.root / "questions"
        scoped.mkdir()
        (scoped / ".loop.json").write_text('{"allow":["studio/@person"]}')
        restricted = sdk["Loop"](pair.root / "alex/loop.sock", scoped)
        assert "followUp" not in restricted.person_status("studio", "summary")
        assert not restricted.offers("studio")["offers"]
        (scoped / ".loop.json").write_text(
            '{"allow":["studio/*"],"deny":["studio/@person"]}'
        )
        assert not restricted.offers("studio")["acceptsRequests"]
        assert restricted.offers("studio")["offers"] == [linked]
        try:
            restricted.person_status("studio", "summary")
        except ValueError as exc:
            assert "scope" in str(exc)
        else:
            raise AssertionError("Denied question visible")
        print("PASS explicit opt-in, idempotent offer, private scope and no grant")

        request = caller.ask("studio", target, linked["offer"], "next", text="Next")
        assert request["status"] == "waiting"
        cli("studio", "requests", "hide", "alex", target)
        assert caller.status("studio", target, "next")["status"] == "changed"
        assert "followUp" not in caller.person_status("studio", "summary")
        cli(*command, deny=True)
        assert not caller.offers("studio")["offers"]
        assert owner.publish("alex", target)["offer"] != linked["offer"]
        assert "followUp" not in caller.person_status("studio", "summary")
        print("PASS separate review, withdrawal and no revival after republication")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
