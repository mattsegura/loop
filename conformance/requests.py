"""Two real Loop nodes with temporary keys, direct connections and fixed synthetic inputs."""

from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import runpy
import json
import subprocess
import sys
import time

Pair = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py")
)["Pair"]


def resources(binary):
    """Use a separate pair to exercise a published value and a fixed local write."""
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        pair.pair("fixture")
        cli = pair.cli
        sdk = runpy.run_path(
            str(Path(__file__).resolve().parents[1] / "sdk/python/loop_client.py")
        )
        owner = sdk["Owner"](pair.root / "studio/loop.sock", pair.root)
        client = sdk["Loop"](pair.root / "alex/loop.sock", pair.root)
        published = pair.root / "summary.txt"
        published.write_text("Green")
        outbox = pair.root / "outbox.txt"
        script = pair.root / "record.py"
        script.write_text("""import sys
from pathlib import Path
data = sys.stdin.buffer.read()
if not 0 < len(data) <= 128 or not data.isalpha():
    raise SystemExit(1)
with Path(sys.argv[1]).open('ab') as stream:
    stream.write(data + b'\\n')
print('recorded')
""")
        cases = [
            ("fixture.summary", ["/bin/cat", str(published)], "", "Green"),
            (
                "fixture.record",
                [sys.executable, "-ISB", str(script), str(outbox)],
                "Sample",
                "recorded\n",
            ),
        ]
        for target, command, payload, expected in cases:
            cli("studio", "expose", "cmd", target, "--no-args", "--", *command)
            offer = owner.publish("alex", target)["offer"]

            def submit():
                return client.ask("studio", target, offer, target, text=payload)

            ticket = submit()["ticket"]
            assert owner.review(ticket)["input"] == payload
            if target == "fixture.record":
                assert not outbox.exists()
            owner.run_once(ticket)
            for _ in range(100):
                result = client.status("studio", target, target)
                if result["status"] != "dispatching":
                    break
                time.sleep(0.05)
            assert (
                result["status"] == "succeeded" and result["result"] == expected
            ), result["status"]
            assert submit()["status"] == "succeeded"
        assert outbox.read_bytes() == b"Sample\n"
        print(
            "PASS published summary and exactly one observed synthetic write on resubmission"
        )


def main(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        pair.pair("fixture")
        for name in ("fixture.echo", "fixture.other"):
            cli("studio", "expose", "cmd", name, "--no-args", "--", "/bin/cat")

        def owner(*args, **kw):
            return cli("studio", "requests", *args, **kw)

        def caller(*args, **kw):
            return cli("alex", "requests", *args, **kw)

        dest = "studio/fixture.echo"
        subject = ("alex", "fixture.echo")
        assert not caller("list", "studio")["offers"]
        offer = owner("publish", *subject)["offer"]
        assert caller("list", "studio")["offers"] == [
            {"target": "fixture.echo", "offer": offer}
        ]
        cli("alex", "run", dest, deny=True)

        def ask(op, text, **kw):
            return caller("ask", dest, offer, op, "--stdin", stdin=text, **kw)

        sdk = runpy.run_path(
            str(Path(__file__).resolve().parents[1] / "sdk/python/loop_client.py")
        )
        client = sdk["Loop"](pair.root / "alex/loop.sock", pair.root)
        provider = sdk["Owner"](pair.root / "studio/loop.sock", pair.root)
        assert client.offers("studio")["offers"][0]["offer"] == offer
        key = client.ask("studio", "fixture.echo", offer, "sdk", text="sdk")["ticket"]
        assert provider.review(key)["input"] == "sdk"
        provider.decline(key)
        assert client.status("studio", "fixture.echo", "sdk")["status"] == "declined"

        def tool(name, **params):
            message = dict(
                jsonrpc="2.0",
                id=1,
                method="tools/call",
                params=dict(name=name, arguments=params),
            )
            res = subprocess.run(
                [
                    pair.binary,
                    "mcp",
                    "--dir",
                    str(pair.root / "alex"),
                    "--peer",
                    "studio",
                    "--no-relay",
                    "--cwd",
                    str(pair.root),
                ],
                input=json.dumps(message) + "\n",
                capture_output=True,
                text=True,
                timeout=15,
                cwd=pair.root,
                env=pair.env,
                check=True,
            )
            reply = json.loads(res.stdout)
            assert "result" in reply and not reply["result"].get("isError"), reply.get(
                "error"
            )
            return json.loads(reply["result"]["content"][0]["text"])

        assert (
            tool("loop_search", requestable=True, peer="studio")["offers"][0]["offer"]
            == offer
        )
        key = tool(
            "loop_run", target=dest, offer=offer, operationId="agent", stdin="synthetic"
        )["ticket"]
        assert provider.review(key)["input"] == "synthetic"
        provider.decline(key)
        assert (
            tool("loop_inspect", type="request", target=dest, id="agent")["status"]
            == "declined"
        )
        print("PASS SDK and three-tool MCP request, owner review and receipt")
        ticket = ask("first", "hello\n")["ticket"]
        assert ticket == ask("first", "hello\n")["ticket"]
        ask("first", "changed", deny=True)
        assert owner("review", ticket)["input"] == "hello\n"
        cli("studio", "down")
        cli("studio", "up", "--no-relay")
        assert owner("review", ticket)["input"] == "hello\n"
        assert owner("once", ticket)["status"] == "dispatching"
        owner("once", ticket, deny=True)

        def wait(op):
            for _ in range(60):
                report = caller("status", dest, op)
                if report["status"] != "dispatching":
                    return report
                time.sleep(0.05)
            raise TimeoutError("no receipt")

        assert wait("first")["result"] == "hello\n"
        cli("alex", "run", dest, deny=True)
        assert ask("first", "hello\n")["status"] == "succeeded"
        print(
            "PASS private discovery, exact input, provider restart, single use and replay"
        )
        ticket = ask("deny", "test")["ticket"]
        owner("decline", ticket)
        assert wait("deny")["status"] == "declined"
        ticket = ask("stop", "test")["ticket"]
        caller("cancel", dest, "stop")
        owner("once", ticket, deny=True)
        assert wait("stop")["status"] == "cancelled"
        ticket = ask("old", "test")["ticket"]
        owner("hide", *subject)
        assert wait("old")["status"] == "changed"
        owner("once", ticket, deny=True)
        ask("old2", "test", deny=True)
        offer = owner("publish", *subject)["offer"]
        print("PASS decline, cancellation and withdrawn offer")
        ticket = ask("repeat", "go")["ticket"]
        owner("approve", ticket, "4", "120")
        assert wait("repeat")["result"] == "go"
        assert owner("pause", *subject)["grant"]["pausedRemaining"] == 3
        cli("alex", "run", dest, deny=True)
        assert owner("reduce", *subject, "1")["grant"]["pausedRemaining"] == 1
        assert owner("resume", *subject)["grant"]["remaining"] == 1

        def race(i):
            try:
                cli(
                    "alex",
                    "run",
                    "--operation-id",
                    "race-" + str(i),
                    dest,
                    stdin="test",
                )
                return True
            except RuntimeError:
                return False

        with ThreadPoolExecutor(2) as pool:
            assert sum(pool.map(race, range(2))) == 1
        print(
            "PASS first dispatch debit, pause, reduction, resume and concurrent last use"
        )
        ticket = caller("ask", dest, offer, "future")["ticket"]
        owner("once", ticket, deny=True)
        owner("approve", ticket, "5", "120")
        assert wait("future")["status"] == "granted"
        assert owner("review", ticket)["existingGrant"]["remaining"] == 5
        cli(
            "studio",
            "allow",
            "alex",
            "--only",
            "fixture.other",
            "--keep",
            "--ttl-secs",
            "120",
            "--max-uses",
            "2",
        )
        assert owner("revoke", *subject)["active"] == ["fixture.other"]
        cli("alex", "run", dest, deny=True)
        cli("alex", "run", "studio/fixture.other", stdin="ok")
        assert not caller("list", "studio")["offers"]
        print("PASS access only and revocation preserving unrelated permission")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
    resources(Path(sys.argv[1]).resolve())
