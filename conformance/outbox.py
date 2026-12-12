"""Synthetic Core-only checks for pinned RPC, deferred delivery and repeat limits."""

from contextlib import ExitStack
from pathlib import Path
import runpy
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
Pair = runpy.run_path(str(ROOT / "examples/proofs/check.py"))["Pair"]
sdk = runpy.run_path(str(ROOT / "sdk/python/loop_client.py"))


def main(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        for name in ("studio", "alex"):
            cli(name, "up", "--name", name, "--no-relay")
            stack.callback(cli, name, "down")
        cli("alex", "join", cli("studio", "invite")["ticket"], "--no-relay")
        studio = cli("studio", "status")["endpointId"]
        alex = cli("alex", "status")["endpointId"]
        caller = sdk["Loop"](pair.root / "alex/loop.sock", pair.root)
        owner = sdk["Owner"](pair.root / "studio/loop.sock", pair.root)
        owner.receive(alex, True)
        remote = dict(
            kind="remote", peer=studio, cwd=str(pair.root), query=dict(kind="list")
        )

        def pinned(pin, action):
            return caller.rpc("pinned_requests", expected_endpoint=pin, action=action)

        assert pinned(alex, remote)["acceptsRequests"]
        for pin, action in (
            (studio, remote),
            (alex, dict(remote, peer="studio")),
            (alex, dict(kind="inbox")),
            (alex, dict(remote, query=dict(kind="status", target="action", id="x"))),
        ):
            try:
                pinned(pin, action)
            except ValueError:
                continue
            raise AssertionError("Invalid pin or owner operation accepted")
        print("PASS pinned caller, recipient and operation restrictions")

        def queue(key, *schedule, text="Synthetic private question", deny=False):
            return cli(
                "alex",
                "outbox",
                "queue",
                studio,
                key,
                *schedule,
                "--stdin",
                stdin=text,
                deny=deny,
            )

        def wait_for(key, predicate):
            end = time.monotonic() + 55
            while time.monotonic() < end:
                items = cli("alex", "outbox", "list")["items"]
                item = next(r for r in items if r["id"] == key)
                if predicate(item):
                    return item
                time.sleep(0.25)
            raise AssertionError(f"{key} timed out in {item['state']}")

        cli("studio", "down")
        queue("bad", "--every", "1", "300", deny=True)
        item = queue("daily", "--every", "86400", "2")
        assert item["state"] == "queued"
        assert item == queue("daily", "--every", "86400", "2")
        queue("daily", "--every", "86400", "2", text="Replacement", deny=True)
        queue("cancelled")
        assert cli("alex", "outbox", "stop", "cancelled")["state"] == "stopped"
        cli("alex", "down")
        data = (pair.root / "alex/state.json").read_bytes()
        assert b"Synthetic private question" not in data
        assert b'"outbox"' in data
        print("PASS encrypted local queue, bounded repeats, duplicate ID and stop")
        cli("studio", "up", "--no-relay")
        cli("alex", "up", "--no-relay")
        row = wait_for("daily", lambda r: len(r["delivered"]) == 1)
        assert row["delivered"] == [item["operationId"]] and row["state"] == "queued"
        assert row["nextDue"] >= int(time.time()) + 86000
        assert row["operationId"] != item["operationId"]
        assert len(owner.inbox()["requests"]) == 1
        receipt = caller.person_status(studio, item["operationId"])
        assert owner.review(receipt["ticket"])["input"] == "Synthetic private question"
        owner.reply(receipt["ticket"], "Manual response")
        cli("alex", "outbox", "stop", "daily")
        assert (
            caller.person_status(studio, item["operationId"])["result"]
            == "Manual response"
        )
        print(
            "PASS restart, reconnect, one delivery, independent receipt and future stop"
        )
        owner.receive(alex, False)
        queue("denied")
        wait_for("denied", lambda r: r["state"] == "blocked")
        owner.receive(alex, True)
        queue("one-shot")
        wait_for("one-shot", lambda r: r["state"] == "delivered")
        assert len(owner.inbox()["requests"]) == 2
        print("PASS recipient opt-out and single delivery")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
