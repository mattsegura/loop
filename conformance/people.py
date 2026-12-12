"""Ask, reply and share separately with three disposable, no-relay identities."""

from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import time

CORE = Path(__file__).resolve().parents[1]
Pair = runpy.run_path(str(CORE / "examples/proofs/check.py"))["Pair"]
sdk = runpy.run_path(str(CORE / "sdk/python/loop_client.py"))


def rejected(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError(f"Unexpectedly allowed {fn.__name__}")


def tool(pair, name, *, pin="studio", deny=False, **params):
    message = dict(
        jsonrpc="2.0",
        id=1,
        method="tools/call",
        params=dict(name=name, arguments=params),
    )
    command = [
        pair.binary,
        "mcp",
        "--dir",
        str(pair.root / "alex"),
        "--no-relay",
        "--cwd",
        str(pair.root),
    ]
    if pin:
        command.extend(["--peer", pin])
    run = subprocess.run(
        command,
        input=json.dumps(message) + "\n",
        capture_output=True,
        text=True,
        timeout=20,
        cwd=pair.root,
        env=pair.env,
        check=True,
    )
    response = json.loads(run.stdout)
    failed = "error" in response or response["result"].get("isError", False)
    assert failed == deny, response.get("error") or response.get("result")
    if not deny:
        return json.loads(response["result"]["content"][0]["text"])


def node_status(pair, expected):
    node = shutil.which("node")
    if not node:
        print("SKIP Node.js client (node not found)")
        return
    module = (CORE / "sdk/node/people.mjs").as_uri()
    run = subprocess.run(
        [node, "--input-type=module"],
        input=f"""
import {{ people }} from {json.dumps(module)};
const client = people("alex/loop.sock");
console.log(JSON.stringify(await client.status("studio", "daily")));
""",
        capture_output=True,
        text=True,
        timeout=20,
        cwd=pair.root,
        env=pair.env,
        check=True,
    )
    assert json.loads(run.stdout)["result"] == expected
    print("PASS independent Node.js client reads the original answer")


def check(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        for name in ("studio", "alex", "guest"):
            cli(name, "up", "--name", name, "--no-relay")
            stack.callback(cli, name, "down")
            if name != "studio":
                cli(name, "join", cli("studio", "invite")["ticket"], "--no-relay")

        owner = sdk["Owner"](pair.root / "studio/loop.sock", pair.root)
        alex = sdk["Loop"](pair.root / "alex/loop.sock", pair.root)
        guest = sdk["Loop"](pair.root / "guest/loop.sock", pair.root)
        endpoint = cli("alex", "status")["endpointId"]
        home = cli("alex", "home", "--name", "Alex's Loop")
        assert home["identity"]["name"] == "Alex's Loop"
        for pin in ("studio", None):
            summary = tool(pair, "loop_search", pin=pin, home=True)
            assert summary["restricted"] and summary.get("identity") is None
            assert not summary.get("outgoing") and "Alex's Loop" not in str(summary)
        print("PASS private home profile and scoped agent views")
        question = "What is today's build status?"
        answer = "Passed ✓"
        assert not alex.offers("studio")["acceptsRequests"]
        rejected(alex.ask_person, "studio", "daily", question)
        cli("studio", "requests", "receive", endpoint, "on")
        assert owner.inbox()["receiving"] == [endpoint]
        assert alex.offers("studio")["acceptsRequests"]
        assert not guest.offers("studio")["acceptsRequests"]
        rejected(guest.ask_person, "studio", "daily", question)
        rejected(alex.ask_person, "studio", "oversize", "é" * 2049)

        scoped = pair.root / "restricted"
        scoped.mkdir()
        (scoped / ".loop.json").write_text('{"allow":["studio/build"]}')
        limited = sdk["Loop"](pair.root / "alex/loop.sock", scoped)
        assert not limited.offers("studio").get("acceptsRequests")
        rejected(limited.ask_person, "studio", "daily", question)
        result = alex.ask_person("studio", "daily", question)
        ticket = result["ticket"]
        assert result["person"] and result["status"] == "waiting"
        assert alex.ask_person("studio", "daily", question)["ticket"] == ticket
        rejected(alex.ask_person, "studio", "daily", "Replace the question")
        rejected(guest.person_status, "studio", "daily")
        rejected(guest.cancel_person, "studio", "daily")
        rejected(limited.person_status, "studio", "daily")
        rejected(limited.cancel_person, "studio", "daily")
        assert owner.review(ticket)["input"] == question
        rejected(owner.run_once, ticket)
        rejected(owner.approve, ticket, uses=2, seconds=300)
        rejected(owner.reply, ticket, "é" * 8193)
        print("PASS opt-in, private discovery, scope, retry, no execution or grant")

        cli("studio", "down")
        cli("studio", "up", "--no-relay")
        assert owner.review(ticket)["input"] == question
        cli("alex", "down")
        cli("studio", "requests", "reply", ticket, "--stdin", stdin=answer)
        rejected(owner.reply, ticket, "Overwritten")
        cli("alex", "up", "--no-relay")
        assert cli("alex", "home")["identity"]["id"] == home["identity"]["id"]
        receipt = cli("alex", "requests", "person-status", "studio", "daily")
        assert receipt["status"] == "replied" and receipt["result"] == answer
        sent = cli("alex", "requests", "inbox")["sent"]
        recovered = next(r for r in sent if r["id"] == "daily")
        assert recovered["status"] == "replied" and recovered["person"]
        assert not any(k in recovered for k in ("input", "text", "result"))
        assert alex.ask_person("studio", "daily", question)["result"] == answer
        rejected(guest.person_status, "studio", "daily")
        node_status(pair, answer)
        print("PASS provider restart, offline caller, manual answer and recovery")

        declined = cli(
            "alex",
            "requests",
            "ask-person",
            "studio",
            "another",
            "--stdin",
            stdin="Another question",
        )
        owner.decline(declined["ticket"])
        assert alex.person_status("studio", "another")["status"] == "declined"
        cancel = alex.ask_person("studio", "stop", "Cancel me")
        assert alex.cancel_person("studio", "stop")["status"] == "cancelled"
        rejected(owner.reply, cancel["ticket"], "Too late")
        waiting = alex.ask_person("studio", "removed", "An open question")
        owner.receive(endpoint, False)
        assert not alex.offers("studio")["acceptsRequests"]
        rejected(alex.ask_person, "studio", "more", "More")
        owner.receive(endpoint, True)
        assert alex.person_status("studio", "removed")["status"] == "changed"
        rejected(owner.reply, waiting["ticket"], "Too late")
        print("PASS decline, cancellation, opt-out and no revival on re-enable")

        assert tool(pair, "loop_search", requestable=True, peer="studio")[
            "acceptsRequests"
        ]
        agent = dict(target="studio/@person", operationId="daily")
        pending = tool(pair, "loop_run", **agent, person="ask", stdin="Agent question")
        assert pending["ticket"] != ticket and pending["status"] == "waiting"
        assert owner.review(pending["ticket"])["input"] == "Agent question"
        tool(pair, "loop_run", **agent, person="cancel")
        status = tool(
            pair, "loop_inspect", type="request", target=agent["target"], id="daily"
        )
        assert status["status"] == "cancelled"
        assert alex.person_status("studio", "daily")["result"] == answer
        print("PASS scoped MCP ask, inspect, cancellation and CLI ID isolation")

        path = pair.root / "daily.txt"
        path.write_text(answer)
        cli(
            "studio", "expose", "cmd", "build", "--no-args", "--", "/bin/cat", str(path)
        )
        cli("alex", "run", "studio/build", deny=True)
        offer = owner.publish(endpoint, "build")["offer"]
        assert not guest.offers("studio")["offers"]
        request = alex.ask("studio", "build", offer, "daily-run", text="")
        rejected(owner.reply, request["ticket"], "Cannot answer an action")
        owner.approve(request["ticket"], uses=3, seconds=300)
        for _ in range(100):
            done = alex.status("studio", "build", "daily-run")
            if done["status"] != "dispatching":
                break
            time.sleep(0.05)
        assert done["status"] == "succeeded" and done["result"] == answer
        owner.receive(endpoint, False)
        path.write_text("New build")
        assert cli("alex", "run", "studio/build")["stdout"] == "New build"
        owner.manage(endpoint, "build", "revoke")
        cli("alex", "run", "studio/build", deny=True)
        print(
            "PASS separately reviewed reusable action, independent opt-out and revoke"
        )


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
