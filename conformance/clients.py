"""One synthetic request through independent clients with separate identities and scopes."""

from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import time
from uuid import uuid4

CORE = Path(__file__).resolve().parents[1]
console = runpy.run_path(str(CORE / "conformance/console.py"))
Pair, Session = console["Pair"], console["Session"]
Owner = runpy.run_path(str(CORE / "sdk/python/loop_client.py"))["Owner"]
Remote = runpy.run_path(str(CORE / "sdk/python/loop_remote.py"))["Remote"]


def mcp(
    pair, name, *, pin="studio", agent="reviewer", workspace="work", deny=False, **args
):
    """Reconnect for every call to prove that a new client can resume this scope."""
    command = [
        pair.binary,
        "mcp",
        "--dir",
        str(pair.root / "alex"),
        "--no-relay",
        "--no-auto-start",
        "--cwd",
        str(pair.root / workspace),
    ]
    if agent:
        command.extend(["--agent", agent])
    if pin:
        command.extend(["--peer", pin])
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
    }
    proc = subprocess.run(
        command,
        cwd=pair.root,
        env=pair.env,
        timeout=20,
        capture_output=True,
        text=True,
        input=json.dumps(message) + "\n",
        check=True,
    )
    response = json.loads(proc.stdout)
    failed = "error" in response or response["result"].get("isError", False)
    assert failed == deny, (name, args, response.get("error"))
    if not deny:
        return json.loads(response["result"]["content"][0]["text"])


def denied(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError(f"Unexpectedly allowed {fn.__name__}")


def wait_for_reply(poll):
    for _ in range(100):
        receipt = poll()
        if receipt["status"] != "dispatching":
            assert receipt["status"] == "succeeded", receipt["status"]
            return receipt["result"]
        time.sleep(0.05)
    raise TimeoutError("Missing result")


def node_handoff(pair):
    node = shutil.which("node")
    if not node:
        print("SKIP Node.js handoff (node not found)")
        return
    cli = pair.cli
    cli(
        "alex",
        "requests",
        "ask-person",
        "studio",
        "from-cli",
        "--stdin",
        stdin="CLI question",
    )
    module = json.dumps((CORE / "sdk/node/people.mjs").as_uri())
    run = subprocess.run(
        [node, "--input-type=module"],
        input=f"""
import {{ people }} from {module};
const caller = people("alex/loop.sock");
const contact = await caller.offers("studio");
if (!contact.acceptsRequests) throw new Error("Recipient opted out");
const request = await caller.ask("studio", "from-node", "A question ✓");
const receipt = await caller.cancel("studio", "from-cli");
console.log(JSON.stringify([request.status, receipt.status]));
""",
        cwd=pair.root,
        env=pair.env,
        capture_output=True,
        text=True,
        timeout=25,
        check=True,
    )
    assert json.loads(run.stdout) == ["waiting", "cancelled"]
    assert (
        cli("alex", "requests", "person-status", "studio", "from-cli")["status"]
        == "cancelled"
    )
    request = cli("alex", "requests", "person-status", "studio", "from-node")
    assert (
        cli("studio", "requests", "review", request["ticket"])["input"]
        == "A question ✓"
    )
    cli("alex", "requests", "cancel-person", "studio", "from-node")
    print("PASS Node.js and CLI request continuity in both directions")


def check(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        for workspace in ("work", "other"):
            (pair.root / workspace).mkdir()
        reviewer = "alex/agents/reviewer"
        for name in ("alex", reviewer, "studio", "vendor"):
            cli(name, "up", "--name", Path(name).name, "--no-relay")
            stack.callback(cli, name, "down")
        for caller in ("alex", reviewer):
            for host in ("studio", "vendor"):
                cli(caller, "join", cli(host, "invite")["ticket"], "--no-relay")

        studio = Owner(pair.root / "studio/loop.sock", pair.root)
        vendor = Owner(pair.root / "vendor/loop.sock", pair.root)
        profile = cli(reviewer, "status")["endpointId"]
        owner = cli("alex", "status")["endpointId"]
        provider = studio.identity()["endpointId"]
        assert owner != profile
        studio.receive(profile, True)
        vendor.receive(profile, True)
        assert mcp(pair, "loop_search", requestable=True)["acceptsRequests"]
        assert not mcp(pair, "loop_search", agent=None, requestable=True)[
            "acceptsRequests"
        ]
        assert mcp(pair, "loop_search", pin="vendor", requestable=True)[
            "acceptsRequests"
        ]
        mcp(pair, "loop_search", peer="vendor", requestable=True, deny=True)
        mcp(
            pair,
            "loop_run",
            target="vendor/@person",
            operationId="q",
            person="ask",
            stdin="Wrong provider",
            deny=True,
        )
        assert not vendor.inbox()["requests"]
        print("PASS named agent has its own key, opt-in and enforced peer pin")

        ask = dict(
            target="studio/@person", person="ask", operationId="q", stdin="Report?"
        )
        query = dict(type="request", target="studio/@person", id="q")
        question = mcp(pair, "loop_run", **ask)
        ticket = question["ticket"]
        assert studio.review(ticket)["input"] == "Report?"
        assert mcp(pair, "loop_run", **ask)["ticket"] == ticket
        for change in (dict(agent=None), dict(pin=None), dict(workspace="other")):
            mcp(pair, "loop_inspect", **query, deny=True, **change)
        cli(reviewer, "requests", "person-status", "studio", "q", deny=True)
        scope = pair.root / "work/.loop.json"
        scope.write_text('{"deny":["studio/@person"]}')
        assert not mcp(pair, "loop_search", requestable=True)["acceptsRequests"]
        mcp(pair, "loop_inspect", **query, deny=True)
        mcp(pair, "loop_run", **ask, deny=True)
        scope.unlink()
        cli(reviewer, "down")
        cli("studio", "requests", "reply", ticket, "--stdin", stdin="Available")
        cli(
            "studio",
            "expose",
            "cmd",
            "report",
            "--manual",
            "--no-args",
            "--",
            "/bin/cat",
        )
        offer = studio.follow_up(ticket, "report")["followUp"]
        cli(reviewer, "up", "--no-relay")
        assert cli(reviewer, "status")["endpointId"] == profile
        reply = mcp(pair, "loop_inspect", **query)
        assert reply["result"] == "Available" and reply["followUp"] == offer
        assert mcp(pair, "loop_run", **ask)["status"] == "replied"
        assert not mcp(pair, "loop_search", requestable=True, agent=None)["offers"]
        print(
            "PASS agent restart, stable receipt, owner CLI reply and live folder filters"
        )

        target = "studio/report"
        cli(reviewer, "run", target, deny=True)
        action = dict(
            target=target, offer=offer["offer"], operationId="task", stdin="First"
        )
        pending = mcp(pair, "loop_run", **action)
        assert studio.review(pending["ticket"])["input"] == "First"
        studio.approve(pending["ticket"], uses=3, seconds=240)

        def poll():
            return mcp(pair, "loop_inspect", type="request", target=target, id="task")

        assert wait_for_reply(poll) == "First"
        cli("alex", "run", target, deny=True)
        assert (
            cli(
                reviewer,
                "run",
                "--operation-id",
                "retry-2",
                "--stdin",
                target,
                stdin="Second",
            )["stdout"]
            == "Second"
        )
        studio.manage(profile, "report", "revoke")
        cli(reviewer, "run", target, deny=True)
        assert "followUp" not in mcp(pair, "loop_inspect", **query)
        print("PASS follow-up, MCP review, same-profile CLI reuse and revocation")

        # The owner now opts in to a second caller explicitly. Each guest link
        # gets a distinct receipt namespace, even when the public ID is reused.
        studio.receive(owner, True)
        first = Remote(Session(pair, "alex", "--questions", provider).url)
        second = Remote(Session(pair, "alex", "--questions", provider).url)
        assert first.snapshot() == {"mode": "questions", "peer": provider}
        op = uuid4().hex
        assert first.ask_person(op, "From guest")["status"] == "waiting"
        denied(second.person_status, op)
        denied(second.cancel_person, op)
        rows = [
            row
            for row in studio.inbox()["requests"]
            if row["peer"] == owner and row["status"] == "waiting"
        ]
        assert len(rows) == 1
        guest_ticket = rows[0]["ticket"]
        assert studio.review(guest_ticket)["input"].endswith("From guest")
        denied(first.review, guest_ticket)
        studio.reply(guest_ticket, "For this session")
        assert first.person_status(op)["result"] == "For this session"
        assert second.ask_person(op, "New question")["status"] == "waiting"
        assert second.cancel_person(op)["status"] == "cancelled"
        assert first.person_status(op)["result"] == "For this session"
        print(
            "PASS Python restricted clients isolate two guest sessions and a reused ID"
        )

        published = studio.publish(owner, "report")["offer"]
        companion = Remote(
            Session(pair, "alex", "--companion", provider + "/report").url
        )
        review = Remote(Session(pair, "studio", "--review", owner + "/report").url)
        denied(review.review, guest_ticket)
        denied(first.ask, published, op, "Not allowed")
        denied(companion.ask_person, op, "Not allowed")
        request = companion.ask(published, op, "Exact payload")
        assert review.review(request["ticket"])["input"] == "Exact payload"
        review.run_once(request["ticket"])
        assert wait_for_reply(lambda: companion.status(op)) == "Exact payload"
        cli("alex", "run", target, deny=True)
        print("PASS one-shot companion and reviewer clients without persistent grants")
        node_handoff(pair)


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
