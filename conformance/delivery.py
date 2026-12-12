"""Offline question delivery on disposable nodes. Only synthetic clocks are advanced."""

import runpy
import sys
from pathlib import Path
import time

helper = runpy.run_path(str(Path(__file__).with_name("request_lifecycle.py")))
fixture, stopped, wait_for = map(helper.get, ("fixture", "stopped", "wait_for"))


def delivery(binary):
    with fixture(binary) as (pair, owner, caller, _):

        def send(*args, **kw):
            return pair.cli("alex", "outbox", *args, **kw)

        endpoint = owner.identity()["endpointId"]

        def schedule(name, **kw):
            return send(
                "queue",
                endpoint,
                name,
                "--every",
                "3600",
                "3",
                "--stdin",
                stdin="Synthetic delivery",
                **kw,
            )

        def row(name):
            return next(r for r in send("list")["items"] if r["id"] == name)

        def due(name, *, age=1, change=None):
            with stopped(pair, "alex") as state:
                item = state["outbox"][name]
                item["due"] = item["retry"] = int(time.time()) - age
                if change:
                    change(item)

        def checkpoint(name, n):
            return wait_for(lambda: row(name), lambda r: len(r["delivered"]) == n)

        schedule("repeat")
        first = checkpoint("repeat", 1)
        due("repeat", age=7200)
        second = checkpoint("repeat", 2)
        assert second["nextDue"] >= int(time.time()) + 3595
        assert (
            second["state"] == "queued"
            and second["delivered"][1] == first["operationId"]
        )
        due("repeat")
        last = checkpoint("repeat", 3)
        assert last["state"] == "delivered" and not last["operationId"]
        assert len(set(last["delivered"])) == len(owner.inbox()["requests"]) == 3
        for key in last["delivered"]:
            status = caller.person_status(endpoint, key)
            assert owner.review(status["ticket"])["input"] == "Synthetic delivery"
        print(
            "PASS three distinct deliveries, overdue wake without catch-up burst",
            flush=True,
        )

        schedule("lost-ack")
        ack = checkpoint("lost-ack", 1)
        # Recreate the durable sender state immediately before recording the first ACK.
        due("lost-ack", change=lambda item: item.update(delivered=0, state="sending"))
        replay = checkpoint("lost-ack", 1)
        assert (
            replay["delivered"] == ack["delivered"]
            and len(owner.inbox()["requests"]) == 4
        )
        send("stop", "lost-ack")
        print(
            "PASS restart after acceptance deduplicates the same occurrence", flush=True
        )

        schedule("expiry")
        checkpoint("expiry", 1)
        due("expiry", age=86405)
        wait_for(lambda: row("expiry"), lambda r: r["state"] == "expired")
        assert len(owner.inbox()["requests"]) == 5
        schedule("integrity")
        checkpoint("integrity", 1)

        def corrupt(item):
            s = item["sealed"]
            item["sealed"] = ("A" if s[0] != "A" else "B") + s[1:]

        due("integrity", change=corrupt)
        wait_for(lambda: row("integrity"), lambda r: r["state"] == "blocked")
        assert len(owner.inbox()["requests"]) == 6
        print("PASS deadline and damaged payload stop future delivery", flush=True)

        schedule("policy")
        checkpoint("policy", 1)
        scope = pair.root / ".loop.json"
        scope.write_text('{"allow":')
        due("policy")
        try:
            wait_for(lambda: row("policy"), lambda r: r["state"] == "blocked")
        finally:
            scope.unlink()
        assert len(owner.inbox()["requests"]) == 7
        print("PASS unreadable workspace policy closes a pending schedule", flush=True)


if __name__ == "__main__":
    delivery(Path(sys.argv[1]).resolve())
