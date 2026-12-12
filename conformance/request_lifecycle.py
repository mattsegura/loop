"""Exercise live request races and restart boundaries in temporary no-relay pairs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import runpy
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
Pair = runpy.run_path(str(ROOT / "examples/proofs/check.py"))["Pair"]
sdk = runpy.run_path(str(ROOT / "sdk/python/loop_client.py"))
DAY = 86400


@contextmanager
def fixture(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        for node in ("studio", "alex"):
            cli(node, "up", "--name", node, "--no-relay")
            stack.callback(cli, node, "down")
        cli("alex", "join", cli("studio", "invite")["ticket"], "--no-relay")
        owner = sdk["Owner"](pair.root / "studio/loop.sock", pair.root)
        caller = sdk["Owner"](pair.root / "alex/loop.sock", pair.root)
        owner.receive("alex", True)
        cli("studio", "expose", "cmd", "echo", "--no-args", "--", "/bin/cat")
        offer = owner.publish("alex", "echo")["offer"]
        yield pair, owner, caller, offer


@contextmanager
def stopped(pair, node):
    """Advance fixture timestamps only. Never modify the machine's clock."""
    pair.cli(node, "down")
    try:
        path = pair.root / node / "state.json"
        state = json.loads(path.read_text())
        yield state
        path.write_text(json.dumps(state))
    finally:
        pair.cli(node, "up", "--no-relay")


def rejected(fn, *args, reason=""):
    try:
        fn(*args)
    except ValueError as exc:
        assert reason in str(exc), str(exc)
    else:
        raise AssertionError(f"Unexpected success for {fn.__name__}")


def race(*calls):
    def attempt(fn):
        try:
            return fn()
        except ValueError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        return list(pool.map(attempt, calls))


def wait_for(fn, predicate):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        row = fn()
        if predicate(row):
            return row
        time.sleep(0.1)
    raise AssertionError("Timed out waiting for request transition")


def concurrency(binary):
    with fixture(binary) as (pair, owner, caller, offer):

        def ask():
            return caller.ask_person("studio", "same", "Question")

        answers = race(*([ask] * 8))
        assert len({r["ticket"] for r in answers}) == 1
        ticket = answers[0]["ticket"]
        assert len(caller.inbox()["sent"]) == len(owner.inbox()["requests"]) == 1
        rejected(caller.ask, "studio", "echo", offer, "same", reason="conflict")
        rejected(caller.cancel, "studio", "echo", "same", reason="conflict")
        rejected(caller.ask_person, "studio", "same", "Changed", reason="intent")
        outcomes = race(
            lambda: owner.reply(ticket, "First"),
            lambda: owner.reply(ticket, "Second"),
            lambda: owner.decline(ticket),
            lambda: caller.cancel_person("studio", "same"),
        )
        status = ask()
        assert status["status"] in {"replied", "declined", "cancelled"}
        observed = [r for r in outcomes if isinstance(r, dict)]
        assert observed and all(
            r["status"] == status["status"] and r["result"] == status["result"]
            for r in observed
        )
        assert (status["result"] in {"First", "Second"}) == (
            status["status"] == "replied"
        )
        assert caller.inbox()["sent"][0]["status"] == status["status"]
        action = caller.ask("studio", "echo", offer, "fixed", text="Synthetic")
        rejected(caller.cancel_person, "studio", "fixed", reason="conflict")
        owner.receive("alex", False)
        assert owner.review(action["ticket"])["status"] == "waiting"
        decisions = race(*([lambda: owner.run_once(action["ticket"])] * 4))
        assert sum(isinstance(r, dict) for r in decisions) == 1
        result = wait_for(
            lambda: caller.status("studio", "echo", "fixed"),
            lambda r: r["status"] != "dispatching",
        )
        assert result["result"] == "Synthetic"
        assert caller.ask("studio", "echo", offer, "fixed", text="Synthetic") == result
        print(
            "PASS concurrent retry, decision race, mixed IDs, independent fixed command"
        )


def capacity(binary):
    with fixture(binary) as (pair, owner, caller, offer):
        for i in range(7):
            caller.ask_person("studio", f"old{i}", "Old question")
        with stopped(pair, "studio") as state:
            for row in state["inbox"]["entries"].values():
                row["created"] -= 120
        ticket = caller.ask_person("studio", "answered", "New question")["ticket"]
        owner.reply(ticket, "Done")
        outcomes = race(
            lambda: caller.ask_person("studio", "last", "Another question"),
            lambda: caller.ask("studio", "echo", offer, "access"),
        )
        assert (
            outcomes.count("Inbox busy") == 1
        ), "Seven old waiting and one recent answer leave one waiting slot"
        assert sum(r["status"] == "waiting" for r in owner.inbox()["requests"]) == 8
        assert (
            caller.ask_person("studio", "answered", "New question")["result"] == "Done"
        )
        for row in owner.inbox()["requests"]:
            if row["status"] == "waiting":
                owner.decline(row["ticket"])
        for i in range(6):
            owner.decline(caller.ask_person("studio", f"new{i}", "Question")["ticket"])
        rejected(caller.ask_person, "studio", "ninth", "Busy", reason="Inbox busy")
        print(
            "PASS independent rate and waiting caps, one final slot across both request types"
        )


def total_capacity(binary):
    with fixture(binary) as (pair, owner, caller, _), ExitStack() as peers:
        cli = pair.cli
        # Eight additional independent senders fill the provider's 64 open
        # slots while leaving the original caller's personal quota empty.
        for i in range(8):
            node = f"sender{i}"
            cli(node, "up", "--name", node, "--no-relay")
            peers.callback(cli, node, "down")
            cli(node, "join", cli("studio", "invite")["ticket"], "--no-relay")
            owner.receive(node, True)
            other = sdk["Loop"](pair.root / node / "loop.sock", pair.root)
            for j in range(8):
                other.ask_person("studio", f"question{j}", "Synthetic")
        rows = owner.inbox()["requests"]
        assert len(rows) == 64
        rejected(
            caller.ask_person, "studio", "overflow", "Question", reason="Inbox busy"
        )
        owner.decline(rows[0]["ticket"])
        accepted = caller.ask_person("studio", "overflow", "Question")
        assert caller.inbox()["sent"][0]["status"] == "waiting"
        owner.reply(accepted["ticket"], "Answer")
        for row in rows[1:]:
            owner.decline(row["ticket"])
        # Backfill completed synthetic history in a stopped fixture so the
        # full ledger boundary doesn't require a two-hour rate-limit wait.
        with stopped(pair, "studio") as state:
            entries = state["inbox"]["entries"]
            sample = entries[rows[0]["ticket"]]
            for index in range(len(entries), 1024):
                key = f"history{index}"
                entries[key] = dict(sample, operation=key)
        assert len(owner.inbox()["requests"]) == 1024
        rejected(caller.ask_person, "studio", "full", "Question", reason="Inbox busy")
        assert caller.ask_person("studio", "overflow", "Question")["result"] == "Answer"
        print(
            "PASS 64 waiting across eight senders and 1024 stored receipts with replay"
        )


def retention(binary):
    with fixture(binary) as (pair, owner, caller, offer):
        pending = caller.ask_person("studio", "open", "Question")["ticket"]
        answer = caller.ask_person("studio", "answered", "Recent")["ticket"]
        gone = caller.ask_person("studio", "gone", "Old")["ticket"]
        owner.reply(answer, "Retained")
        owner.reply(gone, "Expired")
        action = caller.ask("studio", "echo", offer, "act", text="Output")["ticket"]
        owner.run_once(action)
        wait_for(lambda: owner.review(action), lambda r: r["status"] == "succeeded")
        with stopped(pair, "studio") as state:
            rows = state["inbox"]["entries"]
            for ticket, age in [
                (pending, DAY + 1),
                (answer, DAY),
                (gone, 7 * DAY + 1),
                (action, 3601),
            ]:
                rows[ticket]["created"] -= age
        expired = owner.review(pending)
        assert expired["input"] is None and expired["status"] == "expired"
        rejected(owner.reply, pending, "Late")
        assert caller.person_status("studio", "answered")["result"] == "Retained"
        rejected(caller.person_status, "studio", "gone", reason="unavailable")
        act = caller.status("studio", "echo", "act")
        assert act["status"] == "succeeded" and act["result"] is None
        before = caller.ask_person("studio", "before", "Pending")["ticket"]
        pair.cli("studio", "revoke", "alex")
        assert owner.review(before)["status"] == "changed"
        assert not owner.inbox()["receiving"] and not owner.inbox()["offers"]
        rejected(owner.reply, before, "Late")
        print(
            "PASS question expiry, reply and output retention, receipt removal and peer revocation"
        )


def repeat(binary, *, workspace=False):
    with fixture(binary) as (pair, owner, caller, _):
        endpoint = owner.identity()["endpointId"]
        first = pair.cli(
            "alex",
            "outbox",
            "queue",
            endpoint,
            "report",
            "--every",
            "3600",
            "3",
            "--stdin",
            stdin="Daily?",
        )

        def report():
            return pair.cli("alex", "outbox", "list")["items"][0]

        row = wait_for(report, lambda r: len(r["delivered"]) == 1)
        assert row["delivered"] == [first["operationId"]]
        receipt = caller.person_status(endpoint, first["operationId"])
        owner.reply(receipt["ticket"], "Yes")
        scope = pair.root / ".loop.json"
        if workspace:
            scope.write_text('{"deny":["studio/@person"]}')
            rejected(
                caller.person_status, endpoint, first["operationId"], reason="scope"
            )
        else:
            owner.receive("alex", False)
        with stopped(pair, "alex") as state:
            item = state["outbox"]["report"]
            item["due"] = item["retry"] = int(time.time()) - 1
        blocked = wait_for(report, lambda r: r["state"] == "blocked")
        assert blocked["delivered"] == row["delivered"]
        if workspace:
            scope.unlink()
        else:
            owner.receive("alex", True)
        assert report()["state"] == "blocked"
        assert len(owner.inbox()["requests"]) == 1
        assert caller.person_status(endpoint, first["operationId"])["result"] == "Yes"
        cause = "workspace scope" if workspace else "recipient opt-out"
        print(f"PASS second occurrence blocked by {cause}, first reply retained")


if __name__ == "__main__":
    executable = Path(sys.argv[1]).resolve()
    for check in (concurrency, retention, repeat, total_capacity, capacity):
        check(executable)
    repeat(executable, workspace=True)
