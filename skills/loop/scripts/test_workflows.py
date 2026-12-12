"""Synthetic package transport, contacts and user-facing CLI coverage."""

from contextlib import ExitStack
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

import packages


def archive(name, data, kind=tarfile.REGTYPE):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as stream:
        info = tarfile.TarInfo(name)
        info.type = kind
        info.size = len(data)
        stream.addfile(info, BytesIO(data))
    return output.getvalue()


class Workflows(TestCase):
    def test_unsafe_members(self):
        with tempfile.TemporaryDirectory() as temp:
            for name, kind in [
                ("pkg/../escape", tarfile.REGTYPE),
                ("pkg/link", tarfile.SYMTYPE),
                ("pkg/link", tarfile.LNKTYPE),
            ]:
                with self.assertRaises(ValueError):
                    packages.unpack(archive(name, b"", kind), Path(temp), "")
            self.assertEqual(list(Path(temp).iterdir()), [])


@skipUnless(
    os.environ.get("LOOP_TEST_BINARY"), "Set LOOP_TEST_BINARY to a built executable"
)
class Integration(TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
        self.binary = Path(os.environ["LOOP_TEST_BINARY"]).resolve(strict=True)
        for node in ("caller", "host"):
            self.run_cli(node, "up", "--name", node, "--no-relay")
            stack.callback(self.run_cli, node, "down")

    def run_cli(self, node, *args, stdin=b"", ok=True):
        proc = subprocess.run(
            [self.binary, "--dir", self.root / node, "--json", *args],
            cwd=self.root,
            input=stdin,
            capture_output=True,
            timeout=25,
        )
        self.assertEqual(proc.returncode == 0, ok, args[0])
        if ok:
            return json.loads(proc.stdout)

    def test_language(self):
        self.run_cli("host", "expose", "cmd", "health", "--no-args", "--", "/bin/echo", "ok")
        ticket = self.run_cli("host", "invite")["ticket"]
        self.run_cli("caller", "join", "-", "--no-relay", stdin=ticket.encode())
        endpoint = self.run_cli("caller", "status")["endpointId"]
        self.run_cli("host", "contacts", "add", "Alex", endpoint)
        plan = self.run_cli("host", "share", "Let Alex use my health 3 times for 2 hours")
        self.assertEqual(
            (plan["contact"], plan["target"], plan["uses"], plan["ttlSecs"]),
            ("alex", "health", 3, 7200),
        )
        for raw in [
            "Let Alex use my health",
            "Let Alex use my health 0 times today",
            "Let Alex use health 1 time for 0m",
        ]:
            self.run_cli("host", "share", raw, "--apply", ok=False)
        self.assertFalse(self.run_cli("host", "access")["access"][0]["grants"])

    def test_reviewed_github_bytes(self):
        def fixture(text):
            doc = {
                "schemaVersion": 1,
                "name": "fixed",
                "version": "1",
                "targets": [
                    dict(
                        kind="cmd",
                        name="fixed",
                        description="Demo",
                        program="/bin/echo",
                        fixedArgs=[text],
                    )
                ],
            }
            return archive("repo-123/demo/loop.json", json.dumps(doc).encode())

        spec = SimpleNamespace(
            repo="github:example/test@123",
            path="demo",
            review=str(self.root / "review"),
            digest=None,
            update=False,
        )
        with (
            patch.object(packages, "BIN", self.binary),
            patch.dict(os.environ, LOOP_DIR=str(self.root / "host")),
            patch.object(
                packages,
                "fetch",
                side_effect=[fixture("one"), fixture("two"), fixture("one")],
            ) as fetch,
        ):
            preview = packages.github(spec)
            self.assertFalse(preview["installed"])
            self.assertTrue((self.root / "review/loop.json").exists())
            self.assertEqual(
                fetch.call_args.args[0],
                "https://codeload.github.com/example/test/tar.gz/123",
            )
            spec.digest = preview["digest"]
            with self.assertRaises(ValueError):
                packages.github(spec)
            self.assertEqual(packages.github(spec)["installed"], "fixed")

    def test_share(self):
        def host(*args, **kwargs):
            return self.run_cli("host", *args, **kwargs)

        package = self.root / "package"
        doc = host(
            "extension",
            "create",
            "greeting",
            "--description",
            "A test",
            "--output",
            package,
            "--",
            "/bin/echo",
            "hi",
        )
        self.assertFalse(doc["installed"])
        self.assertEqual(
            host("extension", "find", "greeting", "--root", self.root)["available"][0][
                "name"
            ],
            "greeting",
        )
        host("add", package)
        link = host("invite", "--link")["joinLink"].encode()
        self.run_cli("caller", "join", "-", "--no-relay", stdin=link)
        key = self.run_cli("caller", "status")["endpointId"]
        host("contacts", "add", "Alex", "invalid", ok=False)
        host("contacts", "add", "Alex", key)
        host("expose", "tcp", "whole", ":9980")
        host("expose", "pipe", "session", "--", "/bin/cat")
        host("expose", "cmd", "variable", "--allow-args", "--", "/bin/echo")
        for name in ("whole", "session", "variable"):
            host(
                "share",
                f"Let Alex use my {name} 2 times for 1 hour",
                "--apply",
                ok=False,
            )
        request = "Let Alex use my greeting 2 times for 1 hour"
        preview = host("share", request)
        self.assertEqual(preview["uses"], 2)
        host("expose", "cmd", "other", "--no-args", "--", "/bin/echo", "test")
        host(
            "allow",
            key,
            "--only",
            "greeting",
            "--if-revision",
            str(preview["stateRevision"]),
            ok=False,
        )
        host("allow", key, "--only", "other")
        scope = self.root / ".loop.json"
        scope.write_text('{"allow":["local/other"]}')
        host("share", request, "--apply", ok=False)
        scope.unlink()
        result = host("share", request, "--apply")
        self.assertEqual(result["remaining"], 2)
        self.assertEqual(result["otherAccess"], ["other"])
        mixed = host(
            "inventory", "--cloud-stdin", stdin=b'{"connections":[{"id":"fixture"}]}'
        )
        self.assertEqual(mixed["loop-cloud"]["connections"], [{"id": "fixture"}])
        self.assertEqual(mixed["loop-core"]["status"], "available")
        host("contacts", "remove", "Alex")
        host("share", request, ok=False)
        self.assertIn("greeting", host("access")["access"][0]["targets"])
