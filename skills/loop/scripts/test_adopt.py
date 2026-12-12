"""Safe synthetic coverage for discovery, owner review and the caller boundary."""

from contextlib import ExitStack
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import TestCase, skipUnless
from unittest.mock import patch, Mock

import adopt
import mcp_bridge as bridge


def call(name, **arguments):
    return dict(method="tools/call", params=dict(name=name, arguments=arguments))


class Discovery(TestCase):
    def test_names(self):
        for s in ("Doop", "Add Doop to my Loop.", "add Doop to Loop"):
            self.assertEqual(adopt.target_name(s), "doop")
        for s in ("../auth", "file:///tmp", "$HOME", "..", "a" * 65):
            with self.assertRaises(adopt.Problem):
                adopt.target_name(s)
        self.assertTrue(bridge.matches("doop", "Doop Design"))
        self.assertFalse(bridge.matches("doop", "doopish"))

    def test_no_start_or_credential_output(self):
        entries = {
            "design": dict(command="/missing", env=dict(KEY="SENSITIVE")),
            "design-disabled": dict(enabled=False, url="https://example.org"),
            "loop": dict(
                url="https://useloop.sh/mcp",
                headers={"Authorization": "Bearer SENSITIVE"},
            ),
        }
        with (
            patch.object(bridge, "registry", return_value=entries),
            patch.object(bridge, "Client") as client,
        ):
            result = bridge.discover("design")
            self.assertIn("pi:design", result["servers"])
            self.assertIn("claude:loop", result["cloudSources"])
            self.assertNotIn("SENSITIVE", json.dumps(result))
            self.assertNotIn("disabled", json.dumps(result))
            client.assert_not_called()

    def test_reject_unsafe_or_unresolved_sources(self):
        for entry in [
            dict(url="http://example.org"),
            dict(url="https://user@example.org"),
            dict(url="https://example.org/?token=redact"),
            dict(url="https://example.org/", headers={"Host": "example.net"}),
            dict(url="https://example.org/", bearer_token_env_var="TOKEN"),
            dict(url="https://example.org/", enabled=False),
            dict(command="relative"),
            dict(url="https://example.org", disabled_tools=["edit"]),
            dict(url="https://useloop.sh/mcp/"),
        ]:
            with (
                patch.object(bridge, "registry", return_value={"test": entry}),
                self.assertRaises(bridge.Refused),
            ):
                bridge.source("pi:test")

    def test_transport_rejects_redirects_and_limits_reads(self):
        with patch.object(bridge.http.client, "HTTPSConnection") as http:
            client = bridge.Client(dict(url="https://example.org/mcp"), "https")
            conn = http.return_value
            conn.getresponse.return_value.status = 307
            with self.assertRaises(bridge.Refused):
                client.initialize()
            self.assertEqual(conn.request.call_count, 1)
            conn.close.assert_called_once()
            stream = BytesIO(
                b'event: message\ndata: {"method":"notification"}\n\ndata: {"id":1,"result":{}}\n\n'
            )
            self.assertEqual(client.read_reply(stream, True)["result"], {})
            with patch.object(bridge, "LIMIT", 4), self.assertRaises(bridge.Refused):
                client.read_reply(BytesIO(b"12345"))

    def test_ambiguous_or_incomplete_search(self):
        client = Mock()
        for total, ids in [
            (2, ["photo_app", "photo_tool"]),
            (10, ["photo_app"]),
            (0, []),
        ]:
            client.metadata.return_value = dict(
                total=total, connections=[dict(id=i, name=i) for i in ids]
            )
            with self.assertRaises(bridge.Refused):
                bridge.connection(client, "photo", None)


class Cloud(TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.entry = dict(
            url="https://useloop.sh/mcp", headers={"Authorization": "Bearer SENSITIVE"}
        )
        stack.enter_context(
            patch.object(bridge, "registry", return_value={"loop": self.entry})
        )
        self.client = stack.enter_context(
            patch.object(bridge, "Client")
        ).return_value.__enter__.return_value
        self.schema = dict(
            tool="photo_app__guide",
            inputSchema=dict(type="object"),
            annotations=dict(readOnlyHint=True),
        )
        self.connected = dict(
            id="photo_app",
            enabled=True,
            connected=True,
            toolCount=2,
            enabledToolCount=2,
            tools=["photo_app__guide", "photo_app__edit", "other__guide"],
        )

        def metadata(method, **args):
            if method == "loop__search":
                return dict(
                    total=1, connections=[dict(id="photo_app", name="Photo App")]
                )
            if args["type"] == "connection":
                return self.connected
            if "ids" in args:
                return dict(
                    items=[dict(self.schema, tool=t) for t in reversed(args["ids"])]
                )
            return self.schema

        self.client.metadata.side_effect = metadata
        self.plan = bridge.prepare(dict(name="photo", source="pi:loop", only=["guide"]))

    def test_pass_only_scoped_tool_and_arguments(self):
        self.assertNotIn("SENSITIVE", json.dumps(self.plan))
        self.assertNotIn("headers", json.dumps(self.plan))
        tools = bridge.dispatch(self.plan, dict(method="tools/list"))["tools"]
        self.assertEqual([t["name"] for t in tools], ["guide"])
        msg = call("guide", topic="help")
        msg["params"]["_meta"] = {"server": "other"}
        bridge.dispatch(self.plan, msg)
        self.client.call.assert_called_once_with(
            "loop__run", dict(tool="photo_app__guide", arguments=dict(topic="help"))
        )

    def test_raw_pipe_cannot_change_method_tool_or_read_vault(self):
        for msg in (
            call("edit"),
            call("loop__run"),
            call("other__guide"),
            call("guide", items=[dict(secret="{{vault:SYNTHETIC}}")]),
            dict(method="resources/read"),
        ):
            with self.assertRaises(bridge.Refused):
                bridge.dispatch(self.plan, msg)
        self.client.call.assert_not_called()

    def test_whole_catalog_is_a_snapshot_and_never_a_wildcard(self):
        plan = bridge.prepare(
            dict(name="photo", source="pi:loop", only=[], allTools=True)
        )
        self.assertEqual(plan["only"], ["edit", "guide"])
        self.connected["tools"].append("photo_app__later")
        tools = bridge.dispatch(plan, dict(method="tools/list"))["tools"]
        self.assertEqual([t["name"] for t in tools], ["edit", "guide"])
        with self.assertRaises(bridge.Refused):
            bridge.dispatch(plan, call("later"))
        self.client.call.assert_not_called()

    def test_whole_catalog_refuses_incomplete_or_disabled_tool_lists(self):
        for count in ("toolCount", "enabledToolCount"):
            with (
                patch.dict(self.connected, {count: 1}),
                self.assertRaises(bridge.Refused),
            ):
                bridge.prepare(
                    dict(name="photo", source="pi:loop", only=[], allTools=True)
                )
        self.client.call.assert_not_called()

    def test_large_tool_catalog_uses_smaller_metadata_reads(self):
        def spilled(method, **args):
            if "ids" in args:
                raise json.JSONDecodeError("preview", "", 0)
            return dict(tool=args["id"], inputSchema={})

        self.client.metadata.reset_mock()
        self.client.metadata.side_effect = spilled
        names = ["guide", "edit"]
        items = bridge.describe(self.client, "photo_app", dict.fromkeys(names), names)
        self.assertEqual([i["name"] for i in items], names)
        self.assertEqual(self.client.metadata.call_count, 3)
        self.client.call.assert_not_called()

    def test_lost_response_is_not_retried(self):
        self.client.call.side_effect = TimeoutError
        response = bridge.dispatch(self.plan, call("guide"))
        self.assertTrue(response["isError"])
        self.assertIn("Outcome unknown", response["content"][0]["text"])
        self.client.call.assert_called_once()

    def test_fail_closed_on_drift(self):
        for what, key, value in [
            (self.schema, "inputSchema", {}),
            (self.entry, "url", "https://elsewhere.test/mcp"),
            (self.connected, "enabled", False),
            (self.connected, "url", "https://other.test/mcp"),
            (self.schema, "approvalPolicy", dict(decision="deny")),
            (self.connected, "tools", []),
        ]:
            with patch.dict(what, {key: value}), self.assertRaises(bridge.Refused):
                bridge.dispatch(self.plan, call("guide"))
        self.client.call.assert_not_called()


FIXTURE = """
import json,os,sys
from pathlib import Path
Path("started").touch()
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"protocolVersion":"2025-06-18"}
    elif msg["method"] == "tools/list":
        result = {"tools":[{"name":name,"annotations":{"readOnlyHint":name=="guide"},"inputSchema":{"type":"object"}} for name in ("guide","edit")]}
    else:
        name = msg["params"]["name"]
        Path("called").write_text(name)
        assert os.environ["LOCAL_ONLY"] == "synthetic-credential"
        result = {"content":[{"type":"text","text":"answer:" + msg["params"]["arguments"]["topic"]}]}
    print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":result}),flush=True)
"""


@skipUnless(
    os.environ.get("LOOP_TEST_BINARY"), "Set LOOP_TEST_BINARY to a built executable"
)
class Paired(TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(
            stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
        ).resolve()
        self.binary = Path(os.environ["LOOP_TEST_BINARY"]).resolve(strict=True)
        script = self.root / "sample.py"
        script.write_text(FIXTURE)
        self.registry = self.root / ".pi/agent/mcp.json"
        self.registry.parent.mkdir(parents=True)
        entry = dict(
            command=sys.executable,
            args=["-ISB", str(script)],
            env=dict(LOCAL_ONLY="synthetic-credential"),
        )
        self.registry.write_text(json.dumps(dict(mcpServers=dict(sample=entry))))
        (self.root / "caller-home").mkdir()
        for node in ("studio", "client"):
            self.cli(node, "up", "--name", node, "--no-relay")
            stack.callback(self.cli, node, "down")

    def run_loop(self, node, args, stdin="", success=True):
        home = self.root if node == "studio" else self.root / "caller-home"
        proc = subprocess.run(
            [self.binary, "--dir", self.root / node, *args],
            env=dict(PATH=os.environ["PATH"], HOME=str(home)),
            cwd=self.root,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=25,
        )
        self.assertEqual(
            proc.returncode == 0, success, proc.stderr[:200] + proc.stdout[:200]
        )
        self.assertNotIn("synthetic-credential", proc.stdout + proc.stderr)
        return proc.stdout

    def cli(self, node, *args, **kwargs):
        return json.loads(self.run_loop(node, ["--json", *args], **kwargs))

    def test_peer_only_gets_selected_tools(self):
        info = self.cli("studio", "add", "Add Sample to my Loop")
        self.assertEqual(info["servers"], ["pi:sample"])
        self.assertFalse((self.root / "started").exists())
        args = ["add", "sample", "--from", "pi:sample"]
        self.assertEqual(self.cli("studio", *args)["tools"], ["edit", "guide"])
        entire = self.cli("studio", *args, "--all-tools")
        self.assertEqual(entire["only"], ["edit", "guide"])
        self.assertFalse(entire["installed"])
        args += ["--only", "guide"]
        review = self.root / "review"
        plan = self.cli("studio", *args, "--review", review)
        self.assertFalse(plan["installed"])
        self.assertNotEqual(entire["digest"], plan["digest"])
        self.assertEqual(plan["toolReview"][0]["name"], "guide")
        self.assertNotIn("synthetic-credential", (review / "source.json").read_text())
        self.cli("studio", *args, "--digest", "0" * 64, success=False)
        self.assertFalse((self.root / "called").exists())
        result = self.cli("studio", *args, "--digest", plan["digest"])
        self.assertTrue(result["installed"])
        self.assertEqual(result["grants"], [])
        self.cli(
            "client",
            "join",
            self.cli("studio", "invite")["ticket"],
            "--name",
            "client",
            "--no-relay",
        )
        target = "studio/sample"
        self.assertNotIn(target, json.dumps(self.cli("client", "map")))
        self.cli("studio", "allow", "client", "--only", "sample", "--ttl-secs", "120")
        queries = [
            ("loop_search", dict(inspect=target)),
            ("loop_run", dict(target=target, mcpTool="edit")),
            (
                "loop_run",
                dict(target=target, mcpTool="guide", arguments=dict(topic="hello")),
            ),
        ]
        lines = [
            dict(
                method="initialize",
                params=dict(
                    protocolVersion="2024-11-05",
                    capabilities={},
                    clientInfo=dict(name="test", version="1"),
                ),
                id=0,
            ),
            dict(method="notifications/initialized"),
        ]
        lines.extend(
            dict(method="tools/call", id=i, params=dict(name=n, arguments=a))
            for i, (n, a) in enumerate(queries, 1)
        )
        out = self.run_loop(
            "client",
            ["mcp", "--peer", "studio", "--no-relay", "--no-auto-start"],
            "".join(json.dumps(dict(jsonrpc="2.0", **line)) + "\n" for line in lines),
        )
        replies = {r["id"]: r for r in map(json.loads, out.splitlines())}
        tools = json.loads(replies[1]["result"]["content"][0]["text"])["tools"]
        self.assertEqual([t["name"] for t in tools], ["guide"])
        self.assertIn("not permitted", json.dumps(replies[2]))
        self.assertIn("answer:hello", json.dumps(replies[3]))
        self.assertEqual((self.root / "called").read_text(), "guide")
        self.cli("studio", "revoke", "client")
        self.assertNotIn(target, json.dumps(self.cli("client", "map")))
        self.cli("studio", "extension", "remove", "sample")
