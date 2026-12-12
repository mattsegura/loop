"""Disposable end-to-end Loop journeys. Pass a local build and optionally --screenshots DIR."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import sys

from playwright.sync_api import sync_playwright

helpers = runpy.run_path(str(Path(__file__).with_name("console.py")))
Pair, Session = helpers["Pair"], helpers["Session"]


def click(page, name):
    modal = page.locator("dialog[open]")
    scope = modal if modal.count() else page
    scope.get_by_role("button", name=name, exact=True).first.click()


def navigate(page, section):
    page.locator("nav").get_by_text(section, exact=True).click()
    page.get_by_role("heading", level=1, name=section, exact=True).wait_for()


def close(page):
    page.keyboard.press("Escape")
    page.locator("dialog").wait_for(state="hidden")


def first_use(binary, open_view):
    """Use browser controls for setup. Copy an invite in memory only."""
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        for name in ("builder", "guest"):
            pair.cli(name, "up", "--name", name, "--no-relay")
            stack.callback(pair.cli, name, "down")
        builder = open_view(Session(pair, "builder"), 1280)
        guest = open_view(Session(pair, "guest"), 375)
        stack.callback(builder.close)
        stack.callback(guest.close)
        navigate(builder, "Devices")
        click(builder, "Create invitation")
        click(builder, "Create invitation")
        builder.locator("dialog #title").filter(
            has_text="Private invitation"
        ).wait_for()
        token = builder.locator("dialog pre").inner_text()
        close(builder)
        navigate(guest, "Devices")
        click(guest, "Join a device")
        guest.locator("dialog textarea").fill(token)
        click(guest, "Join")
        host = pair.cli("builder", "status")["endpointId"]
        guest.locator("dialog pre").filter(has_text=host).wait_for()
        close(guest)
        click(builder, "Refresh")
        builder.locator("#content").get_by_text("guest", exact=True).wait_for()
        assert not pair.cli("guest", "map")["targets"]
        print(
            "PASS two new devices paired entirely through the dashboard with no granted actions",
            flush=True,
        )

        navigate(builder, "Actions")
        click(builder, "Connect an action")
        builder.get_by_label("Program or installed command").fill("/bin/echo")
        builder.get_by_label("Action name").fill("build-status")
        builder.get_by_label("What it does").fill("Return the synthetic build status")
        builder.get_by_label("Fixed arguments", exact=False).fill("Synthetic pass")
        click(builder, "Review action")
        click(builder, "Connect privately")
        builder.locator("dialog").wait_for(state="hidden")
        assert not pair.cli("guest", "map")["targets"]
        click(builder, "Share")
        click(builder, "Grant access")
        builder.get_by_label("Total attempts", exact=False).fill("2")
        click(builder, "Grant access")
        builder.locator("dialog").wait_for(state="hidden")
        navigate(builder, "Shares")
        builder.get_by_text("2 remaining", exact=False).wait_for()
        assert (
            pair.cli("guest", "run", "builder/build-status")["stdout"].strip()
            == "Synthetic pass"
        )
        click(builder, "Refresh")
        builder.get_by_text("1 remaining", exact=False).wait_for()
        for action in ("Pause", "Resume", "Revoke"):
            click(builder, action)
            click(builder, action)
            builder.locator("dialog").wait_for(state="hidden")
            if action == "Resume":
                assert pair.cli("guest", "map")["targets"]
            else:
                pair.cli("guest", "run", "builder/build-status", deny=True)
        assert not pair.cli("guest", "map")["targets"]
        print(
            "PASS connect privately, grant, charge once, pause, resume and revoke from the dashboard",
            flush=True,
        )


def run(binary, captures, expiry, engine="chromium"):
    failures = []
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        pair.pair("example")
        pair.cli(
            "studio", "expose", "cmd", "example.echo", "--no-args", "--", "/bin/cat"
        )
        owner = Session(pair, "studio")
        caller = Session(pair, "alex")
        host, sender = (s.api("snapshot")["owner"] for s in (owner, caller))
        playwright = stack.enter_context(sync_playwright())
        browser = getattr(playwright, engine).launch(
            channel="chrome"
            if sys.platform == "darwin" and engine == "chromium"
            else None
        )
        print(f"Testing {engine} {browser.version}", flush=True)
        stack.callback(browser.close)
        context = browser.new_context()
        stack.callback(context.close)
        faults = []

        def open_view(session, width):
            page = context.new_page()
            page.set_default_timeout(4500)
            page.set_viewport_size({"width": width, "height": 800})
            page.on("pageerror", lambda error: faults.append(type(error).__name__))
            page.goto(session.url)
            page.wait_for_selector("#content > *")
            assert page.url == session.origin + "/"
            return page

        def capture(page, name):
            if captures:
                captures.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=captures / (name + ".png"), full_page=True)
            fits = page.evaluate("""() => document.documentElement.scrollWidth <= innerWidth
              && Array.from(document.querySelectorAll('dialog[open], main, .row, nav, nav button')).every(
              e=>e.scrollWidth<=e.clientWidth+1)""")
            if not fits:
                failures.append("Horizontal overflow on " + name)

        first_use(binary, open_view)
        receiver = open_view(owner, 1280)
        other = open_view(
            Session(pair, "studio", "--minutes", "1") if expiry else owner, 390
        )
        phone = open_view(caller, 320)
        capture(phone, "phone-home")
        click(phone, "Ask a person")
        phone.locator("dialog textarea").fill("Please explain the sample")
        click(phone, "Send question")
        phone.locator("#error").filter(has_text="not accepting").wait_for()
        if (
            not phone.locator("dialog textarea").count()
            or phone.locator("dialog textarea").input_value()
            != "Please explain the sample"
        ):
            failures.append("Disabled recipient discarded the draft")
        if owner.api("snapshot")["requests"]:
            raise AssertionError("Question arrived without opt-in")
        close(phone)
        navigate(receiver, "People")
        click(receiver, "Allow questions")
        receiver.locator("dialog").get_by_text(sender, exact=False).wait_for()
        click(receiver, "Allow questions")
        receiver.locator("dialog").wait_for(state="hidden")
        receiver.get_by_role("button", name="Stop questions").wait_for()
        assert sender in owner.api("snapshot")["receiving"]
        print("PASS recipient opt-in and private question boundary", flush=True)

        # Close and reopen within the same browser task, before the close event.
        for _ in range(3):
            phone.get_by_role("button", name="Ask a person").press("Enter")
            phone.evaluate("""() => {
              document.querySelector('dialog').close();
              document.querySelector('.hero .primary').click();
            }""")
            phone.wait_for_function("() => document.querySelector('dialog').open")
            phone.evaluate(
                "() => new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))"
            )
            if phone.locator("dialog textarea").count() != 1:
                failures.append("Immediate reopen lost dialog contents")
                close(phone)
                break
            close(phone)
        phone.get_by_role("button", name="Ask a person").press("Enter")
        question = "What color is the fixture?\nExample: café ☕"
        phone.locator("dialog textarea").fill(question)
        capture(phone, "phone-question")
        click(phone, "Send question")
        phone.get_by_text("Request · waiting", exact=True).wait_for()
        operation = phone.locator("dialog pre").first.inner_text().splitlines()[-1]
        assert len(operation) == 32
        phone.close()
        navigate(receiver, "Inbox")
        navigate(other, "Inbox")
        for tab in (receiver, other):
            click(tab, "Review")
            tab.get_by_text(question, exact=True).wait_for()
        capture(other, "phone-review")
        receiver.locator("dialog textarea").fill("The fixture is blue.")
        click(receiver, "Send reply")
        receiver.get_by_text("Reply sent", exact=True).wait_for()
        other.locator("dialog textarea").fill("Conflicting answer")
        click(other, "Send reply")
        other.wait_for_selector("#error:not(:empty)")
        if "replied" not in other.locator("#error").inner_text():
            failures.append(
                "Stale review did not explain that the request was answered"
            )
        accepted = caller.api("person-status", peer=host, id=operation)
        assert accepted["result"] == "The fixture is blue."
        print(
            "PASS multi-tab stale reply cannot overwrite an accepted answer", flush=True
        )

        click(receiver, "Offer an action")
        click(receiver, "Select")
        receiver.locator("dialog pre").filter(has_text=sender).wait_for()
        click(receiver, "Offer this action")
        receiver.locator("dialog").wait_for(state="hidden")
        assert not caller.api("discover", peer=host)["granted"]
        fresh = open_view(Session(pair, "alex"), 375)
        navigate(fresh, "Activity")
        capture(fresh, "phone-recovery")
        click(fresh, "Check")
        fresh.get_by_text("The fixture is blue.", exact=True).wait_for()
        capture(fresh, "phone-answer")
        click(fresh, "Request example.echo")
        fresh.locator("dialog textarea").fill("Approved fixture")
        click(fresh, "Request run")
        fresh.get_by_text("Request · waiting", exact=True).wait_for()
        click(receiver, "Refresh")
        click(receiver, "Review")
        receiver.get_by_text('"Approved fixture"', exact=True).wait_for()
        capture(receiver, "desktop-approval")
        click(receiver, "Run once")
        receiver.locator("dialog").wait_for(state="hidden")
        click(fresh, "Check again")
        fresh.get_by_text("Approved fixture", exact=True).wait_for()
        capture(fresh, "phone-result")
        assert not caller.api("discover", peer=host)["granted"]
        close(fresh)
        if (
            not fresh.locator("#content")
            .get_by_text("example.echo", exact=True)
            .count()
        ):
            failures.append("Activity did not update after checking the result")
        print(
            "PASS recovered answer, linked offer, exact approval and no residual grants",
            flush=True,
        )

        navigate(fresh, "People")
        capture(fresh, "phone-people")
        navigate(fresh, "Devices")
        capture(fresh, "phone-devices")
        navigate(fresh, "Actions")
        capture(fresh, "phone-actions")
        navigate(fresh, "Activity")
        click(fresh, "Find a question")
        fresh.locator("dialog input").fill(operation)
        click(fresh, "Find request")
        fresh.get_by_text("The fixture is blue.", exact=True).wait_for()
        close(fresh)
        fresh.reload()
        fresh.get_by_text(
            "This private link is missing or has expired.", exact=False
        ).wait_for()
        assert not fresh.locator("#content").inner_text().strip()
        print(
            "PASS phone layout checks, manual recovery and missing-link denial",
            flush=True,
        )
        if expiry:
            other.get_by_role("heading", name="Session closed").wait_for(timeout=65500)
            assert not other.locator("dialog").is_visible()
            assert not other.locator("#content").inner_text().strip()
            assert not other.locator("nav button").count()
            assert "Conflicting answer" not in other.locator("body").inner_text()
            print(
                "PASS expired owner tab clears the open draft, navigation and history",
                flush=True,
            )
        assert not faults, faults
    if failures:
        raise AssertionError("; ".join(failures))
    print("PASS draft retention, immediate modal reopening and activity freshness")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--screenshots", type=Path)
    parser.add_argument(
        "--engine", choices=["chromium", "webkit", "firefox"], default="chromium"
    )
    parser.add_argument(
        "--expiry",
        action="store_true",
        help="Wait for a real one-minute owner session to expire",
    )
    options = parser.parse_args()
    run(options.binary.resolve(), options.screenshots, options.expiry, options.engine)
