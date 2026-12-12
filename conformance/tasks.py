"""Exercise offline enrollment, two no-relay peers and a synthetic outbox."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack


def exercise(binary, base, stack):
    def cli(device, *args, data="", deny=False):
        result = subprocess.run(
            [binary, "--json", "--dir", base / device, *args],
            cwd=base, text=True, input=data, capture_output=True, timeout=25,
        )
        if (result.returncode == 0) == deny:
            raise AssertionError((device, args[:2], result.stdout[:350], result.stderr[:350]))
        return json.loads(result.stdout)

    root = cli("offline", "owner", "init")["root"]
    cli("offline", "owner", "device", deny=True)
    devices = [cli(name, "owner", "device")["device"] for name in ("studio", "alex", "third", "new")]
    cert = cli("offline", "owner", "issue", "3600", *devices[:3])
    invalid = json.loads(json.dumps(cert))
    invalid["directory"]["revision"] += 1
    cli("studio", "owner", "install", root, data=json.dumps(invalid), deny=True)
    for name in ("studio", "alex", "third"):
        cli(name, "owner", "install", root, data=json.dumps(cert))
        cli(name, "owner", "install", root, data=json.dumps(cert), deny=True)
        cli(name, "up", "--name", name, "--no-relay")
        stack.callback(cli, name, "down")
    cli("new", "owner", "install", root, data=json.dumps(cert), deny=True)
    cli("studio", "network", "create")
    outbox = base / "synthetic-outbox"
    script = base / "sender.py"
    script.write_text(
        "import sys,json\n"
        "req=json.load(sys.stdin)\n"
        "with open(sys.argv[1], 'a') as f: print(json.dumps(req['input']),file=f)\n"
        "if req['input']['to']=='lost@example.invalid': sys.exit(1)\n"
        "print(json.dumps({'class':req['class'],'output':{'ok':True}}))\n"
    )
    target, cls = "mail.send", "test.mail.send@1"
    manifest = base / "send.json"
    manifest.write_text(json.dumps(dict(
        name=target, program=sys.executable, fixedArgs=["-ISB", str(script), str(outbox)],
        description="Synthetic local outbox only",
        capability={"class":cls,"id":target,"effect":"irreversible",
                    "inputs":{"type":"object"},"outputs":{"type":"object"}},
    )))
    cli("studio", "add", str(manifest))
    assert cli("studio", "task", "inspect", target)["callerActions"]
    cli("studio", "network", "bind", "mail", "local", "--ttl-secs", "900")
    ticket = cli("studio", "network", "invite", "alex")["ticket"]
    cli("alex", "network", "join", ticket, "--no-relay")
    ticket = cli("studio", "network", "invite", "third")["ticket"]
    cli("third", "network", "join", ticket, "--no-relay")
    cli("studio", "allow", "alex", "--only", target, "--max-uses", "4", "--ttl-secs", "600", "--keep")

    # Wait for the member that will take over to know the complete roster.
    end = time.monotonic() + 15
    while len(cli("alex", "network", "status")["members"]) != 3:
        assert time.monotonic() < end, "Incomplete enrollment"
        time.sleep(.15)

    def task(*args, **kwargs):
        return cli("alex", "task", *args, **kwargs)

    task("subscribe", "audit", "120")
    task("draft", "private", "120", "first-line", data="reviewed\nnever send this")
    task("draft", "private", "120", "copy", data="new", deny=True)
    task("draft", "bad", "120", "shell", deny=True)
    task("draft", "big", "120", "count", data="x"*16385, deny=True)
    task("release", "private", "x", deny=True)
    review = task("review", "private", "send1", "60", target, cls, "fixture", "test@example.invalid")
    approved = review["review"]["input"]
    assert approved == dict(account="fixture", to="test@example.invalid", body="reviewed")
    task("release", "send1", "0"*64, deny=True)
    assert not outbox.exists()
    assert task("release", "send1", review["digest"])["state"] == "succeeded"
    task("release", "send1", review["digest"], deny=True)
    assert json.loads(outbox.read_text()) == approved
    lost = task("review", "private", "lost", "60", target, cls, "fixture", "lost@example.invalid")
    task("release", "lost", lost["digest"], deny=True)
    assert task("reconcile", "lost")["state"] == "unknown"
    task("release", "lost", lost["digest"], deny=True)
    assert len(outbox.read_text().splitlines()) == 2
    task("review", "private", "wrong", "60", target, "test.mail.send@2", "fixture", "x", deny=True)
    stale = task("review", "private", "changed", "60", target, cls, "fixture", "x")
    cli("studio", "allow", "alex", "--only", target, "--max-uses", "2", "--ttl-secs", "500", "--keep")
    denial = task("release", "changed", stale["digest"], deny=True)
    assert denial["preflightDenied"] and denial["state"] == "failed"
    assert len(outbox.read_text().splitlines()) == 2
    task("draft", "quick", "2", "count", data="a\nb")
    time.sleep(2.1)
    assert task("status", "quick")["state"] == "expired"
    task("prepare", "generic", "60", target, cls, data=json.dumps(approved))
    task("cancel", "generic")
    task("release", "generic", "x", deny=True)
    assert task("wait", "audit", "1")["ready"]
    task("ack", "audit", "1", deny=True)
    events = task("events", "audit")
    assert events == task("events", "audit") and "reviewed" not in json.dumps(events)
    task("ack", "audit", str(events["events"][-1]["sequence"]))
    assert not task("events", "audit")["events"]
    assert not task("wait", "audit", "1")["ready"]
    task("unsubscribe", "audit")
    task("events", "audit", deny=True)
    stack.close()
    recovery = cli("offline", "owner", "recover", "3600", devices[0], devices[1])
    for name in ("alex", "third"):
        cli(name, "owner", "install", root, data=json.dumps(recovery))
        cli(name, "up", "--name", name, "--no-relay")
        stack.callback(cli, name, "down")
    end = time.monotonic() + 15
    for name in ("alex", "third"):
        while True:
            report = cli(name, "network", "status")
            if report["owner"] == "dev_" + devices[1][:16]:
                break
            assert time.monotonic() < end, (name, "Missing recovery sync",report["revision"])
            time.sleep(.15)
        assert set(report["members"].values()) == {"alex", "third"}
        assert not report["bindings"]["mail"].get("provider")
    stack.close()
    installed = base / "alex" / "owner-lease.json"
    installed.rename(installed.with_suffix(".missing"))
    cli("alex", "up", "--foreground", "--no-relay", deny=True)
    installed.write_text(json.dumps(cert))
    cli("alex", "up", "--foreground", "--no-relay", deny=True)
    installed.with_suffix(".missing").replace(installed)
    replacement = cli("offline", "owner", "issue", "3600", *devices[1:])
    for name in ("new", "alex", "third"):
        cli(name, "owner", "install", root, data=json.dumps(replacement))
    cli("alex", "owner", "install", root, data=json.dumps(cert), deny=True)
    cli("studio", "owner", "install", root, data=json.dumps(replacement), deny=True)
    cli("offline", "owner", "issue", "3600", *devices, deny=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="loop-tasks-") as folder, ExitStack() as stack:
        exercise(Path(sys.argv[1]).resolve(), Path(folder), stack)
    print("PASS offline owner, isolated draft, approved send, unknown recovery and replay")
