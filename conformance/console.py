"""Disposable console checks. Add --browser for Chromium via Playwright."""

import argparse
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import runpy
import subprocess
import sys
import urllib.parse

Pair = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py")
)["Pair"]


class Session:
    def __init__(self, pair, node, *args):
        proc = pair.stack.enter_context(
            subprocess.Popen(
                [pair.binary, "--dir", str(pair.root / node), "web", *args],
                env=pair.env,
                cwd=pair.root,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        )
        pair.stack.callback(lambda: proc.terminate() if proc.poll() is None else None)
        if not proc.stdout.readline().startswith("Private "):
            raise RuntimeError("Console startup failed: " + proc.stderr.read()[-250:])
        self.url = proc.stdout.readline().strip()
        addr = urllib.parse.urlsplit(self.url)
        self.origin = "http://" + addr.netloc
        self.token = addr.fragment
        self.port = addr.port

    def api(self, op, expected=200, bad=False, foreign=False, **params):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=16)
        try:
            conn.request(
                "POST",
                "/api",
                json.dumps(dict(op=op, **params)),
                {
                    "Authorization": "Bearer " + ("wrong" if bad else self.token),
                    "Origin": "https://example.invalid" if foreign else self.origin,
                    "Content-Type": "application/json",
                },
            )
            response = conn.getresponse()
            data = json.loads(response.read())
            assert response.status == expected, (op, response.status, data.get("error"))
            return data
        finally:
            conn.close()


def browser_check(owner, display, review, companion, caller, guest_link):
    from playwright.sync_api import sync_playwright

    Path("target/vision/next").mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            channel="chrome" if sys.platform == "darwin" else None
        )
        errors = []

        def open_view(session, width=1280):
            page = browser.new_page(viewport={"width": width, "height": 870})
            page.set_default_timeout(4500)
            page.on("pageerror", lambda e: errors.append(str(e)[:160]))
            page.goto(session.url)
            page.wait_for_selector("#content > *")
            assert "#" not in page.url
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            return page

        def click(page, name):
            page.get_by_role("button", name=name, exact=True).first.click()

        desktop = open_view(owner)
        desktop.screenshot(path="target/vision/next/desktop.png")
        click(desktop, "My Loop")
        desktop.get_by_text("Loop ID", exact=True).wait_for()
        click(desktop, "Close")
        mobile = open_view(companion, 390)
        click(mobile, "Ask")
        mobile.locator("textarea").fill("Synthetic preview")
        click(mobile, "Request run")
        mobile.get_by_text("Request · waiting").wait_for()
        approval = open_view(review, 390)
        click(approval, "Review")
        approval.get_by_text('"Synthetic preview"', exact=True).wait_for()
        approval.screenshot(path="target/vision/next/mobile.png")
        click(approval, "Run once")
        approval.locator("dialog").wait_for(state="hidden")
        click(mobile, "Check again")
        mobile.get_by_text("Synthetic preview", exact=True).wait_for()
        person = open_view(caller, 390)
        click(person, "Ask a person")
        person.locator("dialog textarea").fill("What is the fixture color?")
        click(person, "Send question")
        person.get_by_text("Request · waiting").wait_for()
        click(desktop, "Refresh")
        click(desktop, "Review")
        desktop.get_by_text("What is the fixture color?", exact=True).wait_for()
        desktop.locator("dialog textarea").fill("Synthetic blue")
        click(desktop, "Send reply")
        desktop.get_by_text("Reply sent", exact=True).wait_for()
        click(desktop, "Offer an action")
        desktop.get_by_text("Make it reusable", exact=True).wait_for()
        click(desktop, "Close")
        click(person, "Check again")
        person.get_by_text("Synthetic blue", exact=True).wait_for()
        assert person.evaluate("document.documentElement.scrollWidth<=innerWidth")
        person.keyboard.press("Escape")
        person.locator("dialog").wait_for(state="hidden")
        person.get_by_role("button", name="Ask a person", exact=True).press("Enter")
        person.locator("dialog textarea").fill("Repeat the synthetic question")
        click(person, "Queue or repeat")
        person.get_by_label("Total deliveries", exact=False).fill("2")
        click(person, "Review schedule")
        person.get_by_text("2 questions, every 24 hours", exact=False).wait_for()
        click(person, "Queue question")
        click(person, "View outbox")
        person.locator("dialog").get_by_role("button", name="Details").click()
        assert person.evaluate("document.documentElement.scrollWidth<=innerWidth")
        person.screenshot(path="target/vision/next/schedule.png")
        click(person, "Stop schedule")
        person.get_by_text("Already sent or in-flight", exact=False).wait_for()
        click(person, "Stop schedule")
        person.get_by_text("stopped", exact=True).wait_for()
        assert caller.api("outbox")["items"][0]["state"] == "stopped"
        private_view = open_view(guest_link, 390)
        assert private_view.locator("nav button").count() == 0
        click(private_view, "Ask a person")
        private_view.locator("dialog textarea").fill("Short guest question")
        click(private_view, "Send question")
        private_view.get_by_text("Request · waiting").wait_for()
        click(private_view, "Cancel request")
        private_view.get_by_text("Request · cancelled").wait_for()
        for name in ("People", "Devices", "Actions", "Shares", "Activity"):
            click(desktop, name)
            desktop.get_by_role("heading", name=name, exact=True).wait_for()
        click(desktop, "Actions")
        click(desktop, "Load inventory")
        desktop.get_by_text("Inventory", exact=True).last.wait_for()
        tv = open_view(display, 1920)
        assert tv.locator("nav button").count() == 0
        assert not errors, errors
        browser.close()
        print(
            "PASS desktop navigation, phone submission, review and result, display layout",
            flush=True,
        )


def check(binary, browser):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        pair.pair("fixture")
        pair.cli(
            "studio", "expose", "cmd", "fixture.echo", "--no-args", "--", "/bin/cat"
        )
        target = "fixture.echo"
        studio = pair.cli("studio", "status")["endpointId"]
        alex = pair.cli("alex", "status")["endpointId"]
        for extra in (["--cert", "unused", "--key", "unused"], ["--display"]):
            blocked = subprocess.run(
                [pair.binary, "--dir", str(pair.root / "studio"), "web",
                 "--listen", "192.168.1.1", *extra],
                env=pair.env, cwd=pair.root, capture_output=True, text=True, timeout=5,
            )
            assert blocked.returncode and "Only restricted views with HTTPS" in blocked.stderr
        print("PASS owner and plaintext display refused non-loopback binding")
        owner = Session(pair, "studio")
        caller = Session(pair, "alex")
        display = Session(pair, "studio", "--display")
        owner.api("snapshot", 403, bad=True)
        owner.api("snapshot", 403, foreign=True)
        snap = owner.api("snapshot")
        assert snap["tools"][0]["name"] == target
        assert owner.api("home")["identity"]["deviceEndpoint"] == studio
        assert "requests" not in display.api("snapshot")
        owner.api("publish", peer=alex, target=target, revision=snap["revision"])
        review = Session(pair, "studio", "--review", alex + "/" + target)
        companion = Session(pair, "alex", "--companion", studio + "/" + target)
        for client in (companion, display, review):
            client.api("invite", 400)
        pair.cli("guest", "up", "--name", "guest", "--no-relay")
        stack.callback(pair.cli, "guest", "down")
        guest = Session(pair, "guest")
        invitation = owner.api("invite")["ticket"]
        joined = guest.api("join", invitation=invitation)
        assert joined["hostEndpointId"] == studio
        assert target not in str(pair.cli("guest", "map"))
        other = guest.api("snapshot")
        assert any(d["endpointId"] == studio and d["outbound"] for d in other["devices"])
        current = owner.api("snapshot")
        assert any(
            d["endpointId"] == other["owner"] and d["status"] in ("allowed", "pending")
            for d in current["devices"]
        )
        owner.api("publish", peer=other["owner"], target=target, revision=current["revision"])
        requested = guest.api("discover", peer=studio)
        assert requested["offers"][0]["target"] == target and not requested["granted"]
        waiting = guest.api(
            "ask", peer=studio, target=target, offer=requested["offers"][0]["offer"],
            id="3" * 32, input="Only the owner may review this",
        )
        assert not review.api("snapshot")["requests"]
        review.api("review", 400, ticket=waiting["ticket"])
        assert owner.api("review", ticket=waiting["ticket"])["input"] == "Only the owner may review this"
        owner.api("decline", ticket=waiting["ticket"])
        owner.api("hide", peer=other["owner"], target=target, revision=owner.api("snapshot")["revision"])
        print("PASS invitation, no implicit grant and separation of reviewers by peer")
        offer = companion.api("snapshot")["offers"][0]["offer"]
        key = companion.api("ask", id="1" * 32, offer=offer, input="test")["ticket"]
        review.api("once", 400, ticket=key)
        assert review.api("review", ticket=key)["input"] == "test"
        review.api("approve", 400, ticket=key, uses=10, seconds=600)
        review.api("decline", ticket=key)
        assert companion.api("status", id="1" * 32)["status"] == "declined"
        print(
            "PASS origin, token, read-only display, restricted companion and review scopes",
            flush=True,
        )
        remote = runpy.run_path(
            str(Path(__file__).resolve().parents[1] / "sdk/python/loop_remote.py")
        )["Remote"]
        sender, recipient = remote(companion.url), remote(review.url)
        ticket = sender.ask(offer, "9" * 32, "SDK preview")["ticket"]
        assert recipient.review(ticket)["input"] == "SDK preview"
        assert sender.cancel("9" * 32)["status"] == "cancelled"
        assert sender.status("9" * 32)["status"] == "cancelled"
        print("PASS restricted remote SDK, exact payload and cancellation", flush=True)
        question = dict(peer=studio, id="7" * 32, text="Synthetic question")
        caller.api("ask-person", 400, **question)
        owner.api("receive", 400, peer=alex, enabled="yes")
        owner.api("receive", peer=alex, enabled=True)
        assert alex in owner.api("snapshot")["receiving"]
        assert caller.api("discover", peer=studio)["acceptsRequests"]
        personal = caller.api("ask-person", **question)
        key = personal["ticket"]
        assert personal["person"] and not personal["execute"]
        assert all(not r.get("person") for r in review.api("snapshot")["requests"])
        for client in (companion, display, review):
            client.api("receive", 400, peer=alex, enabled=True)
            client.api("home", 400)
            client.api("ask-person", 400, **question)
            client.api("reply", 400, ticket=key, text="Restricted")
        review.api("review", 400, ticket=key)
        owner.api("reply", 400, ticket=key, text="Before review")
        assert owner.api("review", ticket=key)["input"] == question["text"]
        owner.api("once", 400, ticket=key)
        owner.api("reply", 400, ticket=key, text=" ")
        owner.api("reply", ticket=key, text="A manual answer")
        reply = caller.api("person-status", peer=studio, id=question["id"])
        assert reply["status"] == "replied" and reply["result"] == "A manual answer"
        question["id"] = "8" * 32
        caller.api("ask-person", **question)
        cancelled = caller.api("cancel-person", peer=studio, id=question["id"])
        assert cancelled["status"] == "cancelled"
        print("PASS opt-in questions, manual replies, cancellation and restricted views")
        owner.api("receive", peer=other["owner"], enabled=True)
        link = Session(pair, "guest", "--questions", studio)
        assert link.api("snapshot") == {"mode": "questions", "peer": studio}
        for op in ("home", "invite", "inventory", "follow-up", "discover", "receive", "ask", "outbox", "queue", "stop-queue"):
            link.api(op, 400, peer=studio, ticket=key, target=target, enabled=True)
        link.api("ask-person", 400, peer=alex, id="7" * 32, text="Wrong recipient")
        result = link.api("ask-person", id="7" * 32, text="Guest question")
        assert result["status"] == "waiting" and "ticket" not in result
        guest_key = next(
            r["ticket"] for r in owner.api("snapshot")["requests"]
            if r["person"] and r["peer"] == other["owner"] and r["status"] == "waiting"
        )
        link.api("review", 400, ticket=guest_key)
        assert owner.api("review", ticket=guest_key)["input"].startswith("[Guest ")
        owner.api("reply", ticket=guest_key, text="Guest answer")
        assert link.api("person-status", id="7" * 32)["result"] == "Guest answer"
        sibling = Session(pair, "guest", "--questions", studio)
        sibling.api("person-status", 400, id="7" * 32)
        guest.api("person-status", 400, peer=studio, id="7" * 32)
        print("PASS guest questions restricted to one recipient and one private link")
        assert caller.api("outbox")["items"] == []
        caller.api("queue", 400, id="0" * 32, peer=studio, text="Test", count=2, every=10)
        assert any(
            r["person"] and r["id"] == "7" * 32 and r["peer"] == studio
            for r in caller.api("snapshot")["sent"]
        )
        if browser:
            browser_check(owner, display, review, companion, caller, link)
        owner.api("receive", peer=other["owner"], enabled=False)
        link.api("ask-person", 400, id="6" * 32, text="Disabled sender")
        owner.api("receive", peer=alex, enabled=False)
        assert not caller.api("discover", peer=studio)["acceptsRequests"]
        snap = owner.api("snapshot")
        owner.api(
            "grant",
            peer=alex,
            target=target,
            uses=3,
            seconds=120,
            revision=snap["revision"],
        )
        discovery = caller.api("discover", peer=studio)
        assert discovery["granted"][0]["name"] == target, discovery.keys()
        result = caller.api(
            "run", peer=studio, target=target, id="2" * 32, input="synthetic"
        )
        assert "synthetic" in json.dumps(result)
        for op in ("pause", "reduce", "resume", "revoke"):
            owner.api(
                op,
                peer=alex,
                target=target,
                remaining=1,
                revision=owner.api("snapshot")["revision"],
            )
        assert not caller.api("discover", peer=studio)["granted"]
        print("PASS grant, discover, invoke, pause, reduce, resume and revoke")
        newer = owner.api(
            "publish",
            peer=alex,
            target=target,
            revision=owner.api("snapshot")["revision"],
        )
        assert not companion.api("snapshot")["offers"]
        companion.api("ask", 400, id="3" * 32, offer=newer["offer"], input="stale")
        new = caller.api(
            "ask",
            peer=studio,
            target=target,
            id="4" * 32,
            offer=newer["offer"],
            input="new",
        )
        review.api("review", 400, ticket=new["ticket"])
        preview = owner.api(
            "preview",
            target="manual-test",
            program="/bin/echo",
            args=["hello"],
            description="Synthetic greeting",
        )
        assert preview["review"]["visibleTo"] == []
        installed = owner.api("connect", token=preview["token"])
        assert installed["installed"] and installed["visibleTo"] == []
        owner.api("connect", 400, token=preview["token"])
        owner.api(
            "follow-up",
            ticket=personal["ticket"],
            target="manual-test",
            revision=owner.api("snapshot")["revision"],
        )
        follow = caller.api("person-status", peer=studio, id="7" * 32)
        assert follow["followUp"]["target"] == "manual-test"
        assert not caller.api("discover", peer=studio)["granted"]
        print(
            "PASS replaced offer blocked, reviewed private connection and consumed preview"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--browser", action="store_true")
    args = parser.parse_args()
    check(args.binary.resolve(), args.browser)
