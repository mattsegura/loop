"""Run with python3 -I extensions/test_adapters.py. Uses only temporary resources."""

import json
import os
import socket
import shutil
import time
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PACKAGES = ("host", "services", "tunnels", "checks")


def load(package):
    return json.loads((ROOT / package / "loop.json").read_text())


def invoke(package, *args, expected=0, env=None):
    result = subprocess.run(
        [sys.executable, "-I", ROOT / package / "adapter.py", *args],
        timeout=7,
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode != expected:
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    return result.stdout


def exchange(sock, payload, callback, read_request=False):
    def serve():
        conn, _ = sock.accept()
        with conn:
            conn.settimeout(3)
            request = conn.recv(4096) if read_request else b""
            conn.sendall(payload)
            return request

    sock.settimeout(3)
    sock.listen(1)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(serve)
        output = callback()
        return output, future.result(timeout=4)


def fake_git(root):
    (root / ".git").mkdir()
    fake = root / "git"
    fake.write_text(
        "#!/bin/sh\n"
        'test "$PWD" -ef "$HOME" || exit 3\n'
        'case "$*" in\n'
        '*"rev-parse --abbrev-ref HEAD") echo main;;\n'
        '*"rev-parse --short HEAD") echo abc1234;;\n'
        '*"status --porcelain -uno --ignore-submodules=all") echo " M sample";;\n'
        "*) exit 1;;\nesac\n"
    )
    fake.chmod(0o700)


class Adapters(unittest.TestCase):
    def test_manifests(self):
        modes = {}
        for name in PACKAGES:
            spec = load(name)
            self.assertEqual(spec["name"], name)
            for target in spec["targets"]:
                key = target["name"]
                self.assertNotIn(key, modes)
                modes[key] = target["kind"]
                if target["kind"] == "tcp":
                    self.assertTrue(target["address"].startswith("127.0.0.1:"))
                else:
                    self.assertEqual(target["fixedArgs"][:2], ["-I", "./adapter.py"])
                    self.assertTrue(target.get("noArgs") or key == "jobs")
        self.assertEqual(
            set(modes),
            {
                "health",
                "docker-status",
                "bb",
                "supabase",
                "obsidian",
                "letta-status",
                "nats",
                "ports",
                "letta",
                "supabase-api",
                "git",
                "jobs",
            },
        )
        self.assertEqual(
            {k for k, v in modes.items() if v == "tcp"}, {"letta", "supabase-api"}
        )

    def test_http_does_not_forward_response_data(self):
        for mode, status, expected in [
            ("http", 200, 0),
            ("couchdb", 401, 0),
            ("http", 401, 1),
            ("http", 302, 1),
        ]:
            with self.subTest(mode=mode, status=status), socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = str(sock.getsockname()[1])
                response = f"HTTP/1.1 {status} Test\r\nContent-Length: 8\r\n\r\nREDACTED".encode()
                output, request = exchange(
                    sock,
                    response,
                    lambda: invoke("services", mode, port, "/test", expected=expected),
                    read_request=True,
                )
                self.assertTrue(request.startswith(b"GET /test "))
                self.assertNotIn("REDACTED", output)
                self.assertEqual(json.loads(output)["http"], status)

    def test_nats(self):
        for greeting, expected in [(b"INFO ", 0), (b"WRONG", 1)]:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = str(sock.getsockname()[1])
                output, _ = exchange(
                    sock,
                    greeting,
                    lambda: invoke("services", "nats", port, expected=expected),
                )
                self.assertEqual(json.loads(output)["natsGreeting"], expected == 0)

    def test_health_and_summary_socket(self):
        self.assertGreater(json.loads(invoke("host", "health"))["diskTotalBytes"], 0)
        with tempfile.TemporaryDirectory() as d:
            for payload, expected in [
                (b"demo running\n", 0),
                (b"", 1),
                (b"X" * 32769, 1),
            ]:
                with socket.socket(socket.AF_UNIX) as sock:
                    path = str(Path(d) / f"report-{len(payload)}")
                    sock.bind(path)
                    output, _ = exchange(
                        sock,
                        payload,
                        lambda: invoke("host", "report", path, expected=expected),
                    )
                    if expected == 0:
                        self.assertEqual(
                            json.loads(output), {"summary": ["demo running"]}
                        )

    def test_tunnels(self):
        commands = invoke("tunnels")
        for key in ["letta", "supabase-api"]:
            self.assertIn(f"loop tunnel PEER/{key} --listen 127.0.0.1:", commands)

    def test_job_permissions_and_results(self):
        self.assertEqual(
            json.loads(invoke("checks", "jobs", "list"))["checks"],
            ["js-check", "python-check", "typecheck"],
        )
        for args in [
            ["run", "unknown"],
            ["run", "python-check", "extra"],
            ["list", "extra"],
        ]:
            invoke("checks", "jobs", *args, expected=1)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "adapter.py").write_bytes(
                (ROOT / "checks" / "adapter.py").read_bytes()
            )
            data = {"repositories": {"test": d}, "checks": {}}
            for status in (0, 7):
                data["checks"]["sample"] = {
                    "repository": "test",
                    "argv": [
                        sys.executable,
                        "-I",
                        "-c",
                        f"print('private'); raise SystemExit({status})",
                    ],
                }
                (root / "checks.json").write_text(json.dumps(data))
                got = invoke(root, "jobs", "run", "sample", expected=int(status != 0))
                self.assertEqual(
                    json.loads(got), {"check": "sample", "exitCode": status}
                )

    def test_git_summary_uses_only_reviewed_directory(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "adapter.py").write_bytes(
                (ROOT / "checks" / "adapter.py").read_bytes()
            )
            (root / "checks.json").write_text(
                json.dumps({"repositories": {"fixture": d}})
            )

            fake_git(root)
            env = dict(os.environ, PATH=d, HOME=d)
            result = json.loads(invoke(root, "git", env=env))
            self.assertEqual(
                result["fixture"],
                {"branch": "main", "revision": "abc1234", "trackedChanges": 1},
            )


@unittest.skipUnless(
    os.environ.get("LOOP_TEST_BINARY"),
    "Set LOOP_TEST_BINARY to run the isolated CLI smoke test",
)
class InstalledAdapters(unittest.TestCase):
    def setUp(self):
        # Short path for the Unix sockets on both macOS and Linux.
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.cli = [
            Path(os.environ["LOOP_TEST_BINARY"]).resolve(strict=True),
            "--dir",
            self.home / "profile",
        ]
        self.env = {
            "HOME": tmp.name,
            "PATH": tmp.name + os.pathsep + os.environ["PATH"],
            "LANG": "C",
        }
        fake_git(self.home)
        self.loop("up", "--no-relay")
        self.addCleanup(self.loop, "down")

    def loop(self, *args, success=True):
        result = subprocess.run(
            [*self.cli, *args],
            cwd=self.home,
            env=self.env,
            timeout=8,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode == 0, success, (args, result.stderr))
        return result.stdout

    def call(self, name, *args, **kwargs):
        return self.loop("run", "local/" + name, *args, **kwargs)

    def install(self, package, tcp_port, socket_name):
        root = self.home / package
        shutil.copytree(ROOT / package, root)
        manifest = load(package)
        for target in manifest["targets"]:
            if package == "services":
                target["fixedArgs"][3] = str(tcp_port)
            if target["kind"] == "tcp":
                target["address"] = f"127.0.0.1:{tcp_port}"
            if target["name"] in {"bb", "docker-status"}:
                target["fixedArgs"][3] = socket_name
        (root / "loop.json").write_text(json.dumps(manifest))
        if package == "checks":
            data = {
                "repositories": {"demo": str(self.home)},
                "checks": {
                    "demo": {
                        "repository": "demo",
                        "argv": [sys.executable, "-I", "-c", "pass"],
                    }
                },
            }
            (root / "checks.json").write_text(json.dumps(data))
        self.loop("extension", "install", package)

    def tunnel_roundtrip(self, target, listener):
        with socket.socket() as pick:
            pick.bind(("127.0.0.1", 0))
            address = pick.getsockname()
        args = [
            *self.cli,
            "tunnel",
            "local/" + target,
            "--listen",
            f"127.0.0.1:{address[1]}",
        ]
        with subprocess.Popen(
            args,
            cwd=self.home,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        ) as proc:

            def receive():
                for _ in range(40):
                    if proc.poll() is not None:
                        self.fail(proc.stderr.read().decode())
                    try:
                        with socket.create_connection(address, timeout=3) as conn:
                            conn.sendall(b"ping")
                            with conn.makefile("rb") as stream:
                                return stream.read(4)
                    except ConnectionRefusedError:
                        time.sleep(0.05)
                self.fail("Tunnel did not start")

            try:
                self.assertEqual(
                    exchange(listener, b"pong", receive, read_request=True),
                    (b"pong", b"ping"),
                )
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def test_install_run_remove(self):
        with socket.socket() as tcp, socket.socket(socket.AF_UNIX) as report:
            tcp.bind(("127.0.0.1", 0))
            report.bind(str(self.home / "report.sock"))
            for package in PACKAGES:
                self.install(package, tcp.getsockname()[1], report.getsockname())
            installed = json.loads(self.loop("--json", "extension", "list"))[
                "extensions"
            ]
            self.assertEqual(sum(len(p["targets"]) for p in installed.values()), 12)
            self.assertIn("diskFreeBytes", self.call("health"))
            self.assertIn("PEER/supabase-api", self.call("ports"))
            self.assertIn("abc1234", self.call("git"))
            self.assertIn("demo", self.call("jobs", "--", "list"))
            self.assertEqual(
                json.loads(self.call("jobs", "--", "run", "demo"))["exitCode"], 0
            )
            self.call("jobs", "--", "run", "demo", "extra", success=False)
            for name in ("bb", "docker-status"):
                out, _ = exchange(report, b"fixture status\n", lambda: self.call(name))
                self.assertIn("fixture status", out)
            for name in ("supabase", "obsidian", "letta-status", "nats"):
                http = name != "nats"
                data = (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                    if http
                    else b"INFO "
                )
                out, _ = exchange(tcp, data, lambda: self.call(name), read_request=http)
                self.assertIn("200" if http else "true", out)
            for name in ("supabase-api", "letta"):
                self.tunnel_roundtrip(name, tcp)
            for package in PACKAGES:
                self.loop("extension", "remove", package)
            self.assertFalse(
                json.loads(self.loop("--json", "extension", "list"))["extensions"]
            )


if __name__ == "__main__":
    unittest.main()
