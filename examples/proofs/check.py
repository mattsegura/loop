"""Opt-in real provider checks. Nothing is installed on an existing Loop identity."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


class Pair:
    """Isolated identities. Only the provider may use the owner's local integration."""

    def __init__(self, stack, binary, owner_home=False):
        self.stack = stack
        self.binary = str(binary)
        self.root = Path(
            stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp", prefix="lp-"))
        ).resolve()
        self.env = dict(
            HOME=str(self.root),
            PATH=os.environ["PATH"],
            TMPDIR=str(self.root),
            LANG="en_US.UTF-8",
        )
        self.owner_home = owner_home

    def command(self, node, *args):
        return [self.binary, "--dir", str(self.root / node), "--json", *args]

    def cli(self, node, *args, stdin="", deny=False):
        env = self.env
        if self.owner_home and node == "studio":
            env = dict(env, HOME=str(Path.home()))
        result = subprocess.run(
            self.command(node, *args),
            cwd=self.root,
            env=env,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=70,
        )
        # A failure may include a private invitation or upstream error. Never echo it.
        require(
            (result.returncode != 0) == deny,
            f"{node} {args[0]} unexpected exit {result.returncode}",
        )
        return json.loads(result.stdout)

    def pair(self, resource, *, prepared=False):
        if prepared:
            self.stack.callback(self.cli, "studio", "down")
        for node in ("alex",) if prepared else ("studio", "alex"):
            self.cli(node, "up", "--name", node, "--no-relay")
            self.stack.callback(self.cli, node, "down")
        if not prepared:
            self.cli("studio", "network", "create")
            self.cli(
                "studio", "network", "bind", resource, "local", "--ttl-secs", "900"
            )
        ticket = self.cli("studio", "network", "invite", "alex")["ticket"]
        self.cli("alex", "network", "join", ticket, "--no-relay")

    def grant(self, action, count):
        self.cli(
            "studio",
            "allow",
            "alex",
            "--only",
            action,
            "--ttl-secs",
            "600",
            "--max-uses",
            str(count),
        )
        targets = self.cli("alex", "map")["targets"]
        require(
            [(t.get("resource"), t["target"]) for t in targets]
            == [(action.split(".")[0], "studio/" + action)],
            "Expected only the bound action",
        )

    def receipts(self):
        rows = []
        directory = self.root / "studio/provider_receipts.d"
        if directory.is_dir():
            for path in sorted(directory.glob("*.json")):
                rows.append(json.loads(path.read_text()))
        state = json.loads((self.root / "studio/state.json").read_text())
        rows.extend(state.get("providerReceipts", {}).values())
        return rows


def demo(pair):
    """A synthetic model echoes input so each result can be checked exactly."""
    action = "model.generate"
    package = pair.root / "model"
    package.mkdir()
    target = dict(
        name=action,
        description="Synthetic model for testing. Echo the supplied prompt.",
        kind="cmd",
        program="/bin/cat",
        noArgs=True,
        capability=dict(
            inputs={"stdin": "UTF-8 prompt"},
            outputs={"stdout": "UTF-8 reply"},
            effect="readOnly",
        ),
    )
    manifest = dict(schemaVersion=1, name="model", version="1.0.0", targets=[target])
    (package / "loop.json").write_text(json.dumps(manifest))
    pair.pair("model")
    pair.cli("studio", "add", str(package))
    pair.cli("alex", "run", action, deny=True)
    key = pair.cli("alex", "status")["endpointId"]
    pair.cli("studio", "contacts", "add", "Alex", key)
    # A relative lifetime keeps the check reproducible just before midnight.
    request = "Let Alex use my AI model 100 times for 10 minutes"
    plan = pair.cli("studio", "share", request)
    require(plan["target"] == action and not plan["applied"], "Unexpected preview")
    grant = pair.cli("studio", "share", request, "--apply")
    require(grant["remaining"] == 100, "Unexpected allowance")
    entries = pair.cli("alex", "map", action)["targets"]
    require(len(entries) == 1 and entries[0]["resource"] == "model", "Discovery failed")
    name = entries[0]["capability"]["id"]
    require(name == action, "Unexpected action")
    print("PASS private until granted, discovered", name, flush=True)
    for index in range(100):
        prompt = f"example {index}"
        args = ("run", "--operation-id", f"demo-{index}", "--stdin", name)
        result = pair.cli("alex", *args, stdin=prompt)
        require(result["stdout"] == prompt, "Wrong result")
        if index == 0:
            pair.cli("alex", *args, stdin=prompt, deny=True)
            receipt = pair.cli("alex", "receipt", "demo-0", "--provider")
            require(receipt["status"] == "succeeded", "Missing provider receipt")
    pair.cli("alex", "run", name, deny=True)
    require(len(pair.receipts()) == 100, "Unexpected execution count")
    print("PASS 100 calls, duplicate and call 101 denied", flush=True)
    pair.grant(action, 1)
    pair.cli("studio", "revoke", "alex")
    pair.cli("alex", "run", name, deny=True)
    require(len(pair.receipts()) == 100, "Execution after revoke")
    print("PASS revoked a fresh grant before it could be used", flush=True)


def doop(pair, source):
    pair.pair("doop")
    review = pair.root / "review"
    preview = pair.cli(
        "studio",
        "add",
        "doop",
        "--from",
        source,
        "--only",
        "get_guide",
        "--review",
        str(review),
    )
    require(
        preview["connection"] == "doop_design"
        and preview["toolReview"][0]["hints"].get("readOnlyHint") is True,
        "Expected read-only Doop guide",
    )
    # Install a single fixed command. The reviewed raw pipe is never granted.
    shutil.copyfile(HERE / "guide.py", review / "guide.py")
    manifest = review / "loop.json"
    data = json.loads(manifest.read_text())
    target = data["targets"][0]
    target.update(
        name="doop.guide",
        kind="cmd",
        noArgs=True,
        timeoutSecs=35,
        description="Read the Doop instructions",
        fixedArgs=["-I", "-S", "-B", "./guide.py", "./bridge.py", "./source.json"],
        capability=dict(effect="readOnly", safeToRetry=True),
    )
    manifest.write_text(json.dumps(data))
    pair.cli("studio", "extension", "install", str(review))
    pair.grant("doop.guide", 3)
    exercise = runpy.run_path(str(HERE.parent / "clients/smoke.py"))["exercise"]
    mcp = [
        pair.binary,
        "mcp",
        "--dir",
        str(pair.root / "alex"),
        "--cwd",
        str(pair.root),
        "--no-relay",
        "--no-auto-start",
        "--peer",
        "studio",
    ]
    for count, name in enumerate(("claude", "codex", "pi"), 1):
        exercise(
            name,
            pair.root,
            pair.env,
            mcp,
            "# Doop Agent Guide",
            target="doop.guide",
            query="doop",
            prompt="Find the Loop Doop guide action and run it.",
        )
        records = pair.receipts()
        require(
            len(records) == count
            and all(
                r["status"] == "succeeded" and r["target"] == "doop.guide"
                for r in records
            ),
            "Expected one successful provider receipt per client",
        )
        print(name, "PASS, Doop guide and provider receipt", flush=True)
    pair.cli("alex", "run", "doop.guide", deny=True)
    require(len(pair.receipts()) == 3, "Unexpected fourth invocation")


def model(pair, weights):
    subprocess.run(
        [
            sys.executable,
            "-ISB",
            str(CORE / "extensions/model/setup.py"),
            "--loop",
            pair.binary,
            "--dir",
            str(pair.root / "studio"),
            "--model",
            str(weights.resolve(strict=True)),
            "--name",
            "studio",
            "--bind-ttl-secs",
            "900",
            "--apply",
            "--no-relay",
        ],
        env=pair.env,
        cwd=pair.root,
        stdout=subprocess.DEVNULL,
        check=True,
        timeout=70,
    )
    pair.pair("model", prepared=True)
    target = "model.complete"
    pair.cli("alex", "run", target, stdin="test", deny=True)
    pair.cli(
        "studio", "contacts", "add", "Alex", pair.cli("alex", "status")["endpointId"]
    )
    request = "Let Alex use my AI model 10 times for 10 minutes"
    preview = pair.cli("studio", "share", request)
    require(
        preview["target"] == "model.complete" and not preview["applied"],
        "Unexpected share preview",
    )
    grant = pair.cli("studio", "share", request, "--apply")
    require(grant["remaining"] == 10, "Expected ten calls")

    def attempts():
        return json.loads((pair.root / "studio/offline.json").read_text())["used"]

    for i in range(10):
        prompt = f"<|im_start|>user\nWhat is {i} + 2? Respond with one digit.<|im_end|>\n<|im_start|>assistant\n"
        result = pair.cli("alex", "run", target, stdin=prompt)
        require(
            result["exitCode"] == 0
            and result["stdout"].strip()
            and attempts() == i + 1,
            "Missing model output",
        )
    pair.cli("alex", "run", target, stdin="test", deny=True)
    receipts = pair.receipts()
    require(
        attempts() == 10
        and len(receipts) == 10
        and all(r["status"] == "succeeded" for r in receipts),
        "Incorrect model budget or receipt count",
    )
    print("Model PASS, ten completions and receipts, eleventh denied", flush=True)
    pair.grant("model.complete", 2)
    with subprocess.Popen(
        pair.command("alex", "run", target),
        cwd=pair.root,
        env=pair.env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as worker:
        worker.stdin.write("Count upwards forever. One, two, three, four,")
        worker.stdin.close()
        end = time.monotonic() + 10
        while attempts() < 11 and worker.poll() is None and time.monotonic() < end:
            time.sleep(0.01)
        time.sleep(0.16)
        require(
            attempts() == 11 and worker.poll() is None,
            "Expected an active model request",
        )
        pair.cli("studio", "revoke", "alex")
        require(worker.wait(timeout=5) != 0, "Active model request was not interrupted")
    pair.cli("alex", "run", target, stdin="test", deny=True)
    require(attempts() == 11, "Unexpected model execution after revoke")
    print("Model PASS, live revoke interrupted request, next call denied", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loop", type=Path, required=True)
    parser.add_argument("--demo", action="store_true", help="Run a disposable synthetic provider")
    parser.add_argument("--doop-source", choices=["pi:loop", "pi:loop-cloud"])
    parser.add_argument("--model", type=Path)
    host = parser.add_mutually_exclusive_group()
    host.add_argument("--cpu-host", choices=["hetzner-dev"])
    host.add_argument("--gpu-host", choices=["hetzner-dev"])
    args = parser.parse_args()
    if not (args.demo or args.doop_source or args.cpu_host or args.gpu_host or args.model):
        parser.error("Choose a proof")
    binary = args.loop.resolve(strict=True)
    print("Core SHA-256", hashlib.sha256(binary.read_bytes()).hexdigest(), flush=True)
    if args.demo:
        with ExitStack() as stack:
            demo(Pair(stack, binary))
    if args.model:
        with ExitStack() as stack:
            model(Pair(stack, binary), args.model)
    if args.cpu_host or args.gpu_host:
        with ExitStack() as stack:
            runpy.run_path(str(HERE / "compute.py"))["compute"](
                Pair(stack, binary, owner_home=True),
                args.cpu_host or args.gpu_host,
                gpu=bool(args.gpu_host),
            )
    if args.doop_source:
        with ExitStack() as stack:
            doop(Pair(stack, binary, owner_home=True), args.doop_source)


if __name__ == "__main__":
    main()
