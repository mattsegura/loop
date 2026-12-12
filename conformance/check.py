"""Black-box Loop/1 checks with temporary device keys and synthetic data only."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
helpers = runpy.run_path(str(ROOT / "examples/proofs/check.py"))
Pair, require = helpers["Pair"], helpers["require"]
Loop = runpy.run_path(str(ROOT / "examples/clients/loop1.py"))["Loop"]
CLASSES = json.loads((ROOT / "protocol/classes.json").read_text())


def denied(operation):
    try:
        result = operation()
    except ValueError:
        return
    require(result.get("receipt", {}).get("status") == "failed", "Expected rejection")


def install(pair, name, options, isolation, source=None):
    package = pair.root / name
    subprocess.run(
        [
            sys.executable,
            "-ISB",
            str(ROOT / "sdk/python/loop_provider.py"),
            "build",
            str(source or ROOT / "examples/providers" / (name + ".py")),
            "--name",
            name,
            "--output",
            str(package),
            "--isolation",
            isolation,
            *options,
        ],
        cwd=pair.root,
        env=pair.env,
        check=True,
        timeout=10,
        stdout=subprocess.DEVNULL,
    )
    report = pair.cli("studio", "extension", "inspect", str(package))
    require(
        report["declaredAuthority"]["isolation"] == isolation
        and report["grants"] == []
        and all(x["environment"] == "empty" for x in report["authority"]),
        "Authority mismatch",
    )
    pair.cli(
        "studio", "extension", "install", str(package), "--digest", report["digest"]
    )


def mcp(pair, target, operation, args, peer="studio"):
    params = {
        "name": "loop_run",
        "arguments": {
            "target": target,
            "operationId": operation,
            "class": "loop." + target + "@1",
            "arguments": args,
        },
    }
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    result = subprocess.run(
        [
            pair.binary,
            "mcp",
            "--dir",
            str(pair.root / "alex"),
            "--no-relay",
            "--peer",
            peer,
            "--cwd",
            str(pair.root),
        ],
        input=json.dumps(request) + "\n",
        capture_output=True,
        text=True,
        timeout=25,
        cwd=pair.root,
        env=pair.env,
        check=True,
    )
    return json.loads(result.stdout)


def sandbox_check(pair):
    # A real provider process must fail to read an unselected file or write beside it.
    probe = pair.root / "probe.py"
    probe.write_text("""from loop_provider import action
import os
from pathlib import Path
@action("probe.read", "loop.skills.read@1")
def check(item, policy):
    path = Path(policy["sources"]["probe"]).parent
    try:
        (path / "SKILL.md").read_bytes()
        raise RuntimeError("Unselected file was readable")
    except OSError:
        pass
    try:
        (path / "forbidden").write_bytes(b"x")
        raise RuntimeError("Unexpected host write")
    except OSError:
        pass
    if "HOME" in os.environ or "PATH" in os.environ:
        raise RuntimeError("Unexpected environment")
    return {"name":"probe", "content":"restricted"}
""")
    install(pair, "probe", ["--source", "probe=" + str(probe)], "sandbox", probe)
    out = pair.cli(
        "studio",
        "invoke",
        "local/probe.read",
        "loop.skills.read@1",
        "--operation-id",
        "sandbox",
        stdin='{"name":"probe"}',
    )
    require(out["output"]["content"] == "restricted", "Sandbox check failed")
    print("PASS unselected file, host write and inherited environment denied")


def exercise(pair, isolation):
    root = pair.root
    skill = root / "SKILL.md"
    skill.write_text("Synthetic guide")
    bookmarks = root / "Bookmarks.json"
    bookmarks.write_text(
        json.dumps(
            {
                "roots": {
                    "bookmark_bar": {
                        "children": [
                            {
                                "type": "url",
                                "name": "Docs",
                                "url": "https://example.org/a?private=value#hidden",
                            },
                            {
                                "type": "url",
                                "name": "Hidden",
                                "url": "https://user:pass@example.org/",
                            },
                            {
                                "type": "url",
                                "name": "Local",
                                "url": "file:///private/test",
                            },
                        ]
                    }
                }
            }
        )
    )
    for node in ("studio", "alex"):
        pair.cli(node, "up", "--name", node, "--no-relay")
        pair.stack.callback(pair.cli, node, "down")
    pair.cli("studio", "network", "create")
    install(pair, "memory", ["--data", str(root / "db")], isolation)
    install(pair, "skills", ["--source", f"demo={skill}"], isolation)
    install(pair, "bookmarks", ["--source", f"bookmarks={bookmarks}"], isolation)
    if isolation == "sandbox":
        sandbox_check(pair)
    require(
        pair.cli("studio", "network", "status")["shared"] == [],
        "Unexpected personal share",
    )
    for resource in ("memory", "skills", "bookmarks"):
        pair.cli("studio", "network", "bind", resource, "local", "--ttl-secs", "900")
    ticket = pair.cli("studio", "network", "invite", "alex")["ticket"]
    pair.cli("alex", "network", "join", ticket, "--no-relay")
    client = Loop(root / "alex/loop.sock", root)
    require(client.profile() == pair.cli("alex", "profile"), "Profile mismatch")
    require(not client.discover()["targets"], "Private capabilities leaked")
    pair.grant("memory.store", 1)
    item = {"key": "theme", "text": "night-fixture"}
    store = "loop.memory.store@1"
    denied(lambda: client.invoke("memory.store", "loop.memory.store@2", item, "v2"))
    pair.cli("alex", "run", "memory.store", deny=True)
    denied(
        lambda: client.rpc(
            "invoke",
            request=dict(
                profile="loop/2",
                operationId="future",
                target="memory.store",
                input=item,
                cwd=str(root),
                **{"class": store},
            ),
        )
    )
    require(not pair.receipts(), "Rejected request debited a use")
    reply = client.invoke("memory.store", store, item, "store")
    require(reply["output"] == {"key": "theme"}, "Memory write")
    denied(lambda: client.invoke("memory.store", store, item, "store"))
    denied(lambda: client.invoke("memory.store", store, item, "exhausted"))
    require(
        client.receipt("store")["status"]
        == client.receipt("store", True)["status"]
        == "succeeded"
        and len(pair.receipts()) == 1,
        "Replay, grant or receipt mismatch",
    )
    require(
        b"night-fixture" not in (root / "studio/state.json").read_bytes(),
        "Input on provider ledger",
    )
    for file in (root / "alex/operations.d").glob("*.json"):
        require(b"night-fixture" not in file.read_bytes(), "Input on controller ledger")
    print(
        "PASS private publication, version checks, raw bypass denial, one-use budget and both receipts"
    )

    def call(name, op, /, **params):
        return client.invoke(name, "loop." + name + "@1", params, op)

    for name in (
        "memory.recall",
        "memory.search",
        "skills.read",
        "skills.search",
        "bookmarks.search",
        "memory.forget",
    ):
        pair.grant(name, 6)
        metadata = client.discover("loop." + name + "@1")["targets"][0]["capability"]
        expected = CLASSES["loop." + name + "@1"]
        require(
            all(
                metadata[k] == expected[k]
                for k in ("inputs", "outputs", "effect", "safeToRetry")
            ),
            "Wrong advertised contract",
        )
        if name == "memory.recall":
            result = pair.cli(
                "alex",
                "invoke",
                name,
                metadata["class"],
                "--operation-id",
                "recall",
                stdin='{"key":"theme"}',
            )
            require(result["output"] == item, "Rust client recall")
            bad = call(name, "invalid", key="theme", path="/")
            require(bad["error"]["code"] == "invalid_input", "Extra property accepted")
        elif name == "memory.search":
            require(
                call(name, "find", query="NIGHT")["output"]["matches"] == [item],
                "Memory search",
            )
        elif name == "skills.read":
            result = mcp(pair, name, "read", {"name": "demo"})["result"]
            require(
                not result["isError"]
                and "Synthetic guide" in result["content"][0]["text"],
                "MCP read",
            )
            wrong = mcp(pair, name, "pinned", {"name": "demo"}, "local")
            require(
                "error" in wrong or wrong["result"]["isError"], "Session pin ignored"
            )
            skill.write_text("Updated guide")
            require(
                call(name, "reread", name="demo")["output"]["content"]
                == "Updated guide",
                "Stale file",
            )
            require(
                call(name, "outside", name="../unselected")["error"]["code"]
                == "not_found",
                "File escape",
            )
        elif name == "skills.search":
            require(
                call(name, "list", query="DE")["output"]["matches"]
                == [{"name": "demo"}],
                "Skills",
            )
        elif name == "bookmarks.search":
            result = call(name, "bookmarks", query="")["output"]["matches"]
            require(
                result == [{"title": "Docs", "origin": "https://example.org"}],
                "URL disclosure",
            )
        else:
            require(
                call(name, "forget", key="theme")["output"]["removed"] is True, "Forget"
            )
            require(
                call(name, "missing", key="theme")["output"]["removed"] is False,
                "Absent key",
            )
    pair.cli("studio", "revoke", "alex")
    # Revocation can close an existing QUIC stream. Inspect the actual provider
    # ledger as well as the possibly indeterminate controller observation.
    count = len(pair.receipts())
    revoked = call("memory.forget", "revoked", key="theme")
    require(
        revoked["receipt"]["status"] in ("unknown", "failed")
        and len(pair.receipts()) == count,
        "Revoked invocation was admitted",
    )
    pair.cli("alex", "down")
    pair.cli("alex", "up", "--name", "alex", "--no-relay")
    require(
        client.receipt("store")["status"] == "succeeded", "Lost receipt after restart"
    )
    denied(lambda: client.invoke("memory.store", store, item, "store"))
    print(
        "PASS all seven classes, Rust CLI, independent client, scoped MCP, live edits, redaction and restart"
    )


def scale(pair):
    pair.pair("reserved")
    # Each package fits the package limit. Together they require multiple frames
    # both on the QUIC stream and again on the caller's Unix socket.
    for batch in range(20):
        directory = pair.root / f"batch{batch}"
        directory.mkdir()
        targets = [
            dict(
                name=f"sample{batch}.{index}",
                description="synthetic discovery",
                kind="cmd",
                program="/bin/cat",
                noArgs=True,
                capability={"inputs": {"note": "é" * 1750}},
            )
            for index in range(16)
        ]
        body = dict(schemaVersion=1, name=directory.name, version="1", targets=targets)
        (directory / "loop.json").write_text(json.dumps(body, ensure_ascii=False))
        pair.cli("studio", "add", str(directory))
    client = Loop(pair.root / "alex/loop.sock", pair.root)
    data = client.discover()
    size = len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())
    require(
        size > 1048576 and len(data["targets"]) == 320, f"Partial map ({size} bytes)"
    )
    require(
        data["targets"] == pair.cli("alex", "map")["targets"], "Client maps disagree"
    )
    print(f"PASS paged peer and local discovery, 320 targets, {size} decoded bytes")

    times = []
    ledger = pair.root / "alex/operations.d"
    first = ledger / (hashlib.sha256(b"bench0").hexdigest() + ".json")
    for index in range(256):
        op = f"bench{index}"
        begin = dict(id=op, digest="a" * 64, target="local/fixture", scope="")
        start = time.perf_counter()
        client.rpc("control", action={"begin": begin})
        client.rpc("control", action={"finish": dict(id=op, state="succeeded")})
        times.append((time.perf_counter() - start) * 1000)
        if index == 0:
            stat = first.stat()
    require(
        first.stat().st_ino == stat.st_ino
        and first.stat().st_mtime_ns == stat.st_mtime_ns,
        "Unrelated receipt rewritten",
    )
    require(len(list(ledger.glob("*.json"))) == 256, "Unexpected ledger size")
    print(
        "PASS 256 durable reserve/finish pairs, first/last 32 median "
        f"{statistics.median(times[:32]):.2f}/{statistics.median(times[-32:]):.2f} ms"
    )


def mixed(pair, older):
    """Older daemon, newer caller, then upgrade only the disposable provider."""
    current = pair.binary
    pair.binary = str(older)
    pair.cli("studio", "up", "--name", "studio", "--no-relay")
    pair.stack.callback(pair.cli, "studio", "down")
    pair.cli(
        "studio", "add", "echo", "--desc", "Synthetic echo", "--", "/bin/echo", "done"
    )
    pair.cli("studio", "run", "--operation-id", "legacy", "local/echo")
    invite = pair.cli("studio", "invite")["ticket"]
    old = Loop(pair.root / "studio/loop.sock", pair.root)
    denied(old.profile)
    pair.binary = current
    pair.cli("alex", "up", "--name", "alex", "--no-relay")
    pair.stack.callback(pair.cli, "alex", "down")
    pair.cli("alex", "join", invite, "--name", "alex", "--no-relay")
    # A new caller must never let a legacy daemon silently ignore a limit.
    pair.cli("studio", "allow", "alex", "--only", "echo", "--max-uses", "1", deny=True)
    require(not pair.cli("alex", "map")["targets"], "Grant reached a legacy daemon")
    pair.binary = str(older)
    pair.cli("studio", "allow", "alex", "--only", "echo")
    pair.binary = current
    require(
        pair.cli("alex", "map")["targets"][0]["name"] == "echo", "Legacy map failed"
    )
    pair.cli("alex", "run", "studio/echo")
    pair.binary = str(older)
    pair.cli("studio", "down")
    pair.binary = current
    folder = pair.root / "studio"
    original = {name: (folder / name).read_bytes() for name in ("state.json", "operations.json")}
    pair.cli("studio", "up", "--name", "studio", "--no-relay")
    for name, content in original.items():
        path = folder / "pre-4.2" / name
        require(path.read_bytes() == content and not path.stat().st_mode & 0o077,
                "Missing or unsafe migration backup")
    require(old.receipt("legacy")["status"] == "succeeded", "Legacy receipt lost")
    pair.cli("studio", "run", "--operation-id", "legacy", "local/echo", deny=True)
    print(
        "PASS legacy profile refusal, peer discovery, ordinary run, upgrade and replay prevention"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--loop", required=True, type=Path)
    parser.add_argument("--legacy-loop", type=Path)
    parser.add_argument(
        "--isolation", choices=["sandbox", "process"], default="sandbox"
    )
    args = parser.parse_args()
    if args.legacy_loop:
        with ExitStack() as stack:
            mixed(Pair(stack, args.loop.resolve()), args.legacy_loop.resolve())
    with ExitStack() as stack:
        exercise(Pair(stack, args.loop.resolve()), args.isolation)
    with ExitStack() as stack:
        scale(Pair(stack, args.loop.resolve()))


if __name__ == "__main__":
    main()
