"""Exercise three identities with disposable local data only."""

from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]
Pair = runpy.run_path(str(CORE / "examples/proofs/check.py"))["Pair"]
Owner = runpy.run_path(str(CORE / "sdk/python/loop_client.py"))["Owner"]


def check(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        entries = []
        for name, kind in (
            ("alex", "person"),
            ("studio", "team"),
            ("shop", "business"),
        ):
            cli(name, "up", "--name", name, "--no-relay")
            stack.callback(cli, name, "down")
            if name != "alex":
                cli("alex", "join", cli(name, "invite")["ticket"], "--no-relay")
            entries.append(
                dict(name=name, kind=kind, endpoint=cli(name, "status")["endpointId"])
            )
        alex, studio, shop = [item["endpoint"] for item in entries]
        path = pair.root / "contacts.json"
        path.write_text(json.dumps(entries[1:]))
        team = Owner(pair.root / "studio/loop.sock", pair.root)
        business = Owner(pair.root / "shop/loop.sock", pair.root)

        def call(*args, text="", denied=False):
            res = subprocess.run(
                [
                    sys.executable,
                    "-ISB",
                    str(HERE / "directory.py"),
                    "--directory",
                    str(path),
                    "--socket",
                    str(pair.root / "alex/loop.sock"),
                    *args,
                ],
                input=text,
                text=True,
                capture_output=True,
                timeout=25,
                cwd=pair.root,
                env=pair.env,
            )
            assert res.returncode == int(denied), res.stderr
            return json.loads(res.stderr if denied else res.stdout)

        assert call("list") == entries[1:]
        call("ask", "studio", "one", text="Question", denied=True)
        call("ask", shop, "one", text="Question", denied=True)
        team.receive(alex, True)
        business.receive(alex, True)
        for target in ("public", "private"):
            cli(
                "studio",
                "expose",
                "cmd",
                target,
                "--no-args",
                "--manual",
                "--",
                "/bin/cat",
            )
        offer = team.publish(alex, "public")["offer"]
        assert call("show", studio)["offers"] == [{"target": "public", "offer": offer}]
        assert not call("show", shop)["offers"]
        ticket = call("ask", studio, "one", text="Question")["ticket"]
        assert team.review(ticket)["input"] == "Question"
        assert business.inbox()["requests"] == []
        team.reply(ticket, "Done")
        assert call("status", studio, "one")["result"] == "Done"
        cli("alex", "run", "studio/public", deny=True)
        team.hide(alex, "public")
        assert not call("show", studio)["offers"]
        call("ask", shop, "two", text="Second question")
        assert call("cancel", shop, "two")["status"] == "cancelled"
        print(
            "PASS local labels, opt-in, only published offers, one recipient, no grant"
        )


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
