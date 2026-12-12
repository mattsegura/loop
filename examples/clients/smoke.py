"""Exercise a disposable pair of Loop nodes. No account or model required."""

import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading

TARGET = "sample/ready"
PROMPT = "Find the Loop ready capability, then run it."


def messages(tool, args):
    # Anthropic Messages stream for Claude Code and Pi.
    block = (
        dict(type="tool_use", id="toolu_" + tool, name=tool, input={})
        if tool
        else dict(type="text", text="")
    )
    delta = (
        dict(type="input_json_delta", partial_json=json.dumps(args))
        if tool
        else dict(type="text_delta", text="done")
    )
    yield (
        "message_start",
        dict(
            message=dict(
                type="message",
                role="assistant",
                id="msg_1",
                model="stub",
                content=[],
                usage=dict(input_tokens=1, output_tokens=0),
            )
        ),
    )
    yield "content_block_start", dict(index=0, content_block=block)
    yield "content_block_delta", dict(index=0, delta=delta)
    yield "content_block_stop", dict(index=0)
    yield (
        "message_delta",
        dict(
            delta=dict(
                stop_reason="tool_use" if tool else "end_turn", stop_sequence=None
            ),
            usage=dict(output_tokens=1),
        ),
    )
    yield "message_stop", {}


def responses(tool, args, namespace):
    # OpenAI Responses stream for Codex.
    result = dict(id="resp_" + (tool or "done"), object="response", output=[])
    yield "response.created", dict(response=result)
    if tool:
        item = dict(
            type="function_call",
            id="fc_" + tool,
            call_id="call_" + tool,
            name=tool,
            arguments=json.dumps(args),
        )
    else:
        item = dict(
            type="message",
            role="assistant",
            id="msg_1",
            content=[dict(type="output_text", text="done")],
        )
    if tool and namespace:
        item["namespace"] = namespace["name"]
    yield "response.output_item.added", dict(output_index=0, item=item)
    yield "response.output_item.done", dict(output_index=0, item=item)
    yield (
        "response.completed",
        dict(response=dict(result, status="completed", output=[item])),
    )


class Stub(BaseHTTPRequestHandler):
    """Drive a two-call conversation, checking the actual results returned by each CLI."""

    timeout = 5

    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size < 4 * 1024 * 1024:
            self.send_error(400)
            return
        body = json.loads(self.rfile.read(size))
        items = body.get("input", body.get("messages", []))
        prior = json.dumps(items)
        names = [t.get("name", "") for t in body.get("tools", [])]
        namespace = next(
            (t for t in body.get("tools", []) if t.get("name") == "mcp__loop"), None
        )
        if namespace:
            names = [t.get("name", "") for t in namespace.get("tools", [])]
        self.server.requests += 1
        if self.server.requests > 4:
            tool, args = None, {}
        elif self.server.found and self.server.marker in prior:
            self.server.verified = True
            tool, args = None, {}
        elif self.server.requests >= 2 and self.server.target in prior:
            self.server.found = True
            tool, args = "loop_run", dict(target=self.server.target)
        else:
            tool, args = "loop_search", dict(query=self.server.query)
        if tool:
            tool = next((n for n in names if n in (tool, f"mcp__loop__{tool}")), None)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        events = (
            responses(tool, args, namespace)
            if "/responses" in self.path
            else messages(tool, args)
        )
        for event, fields in events:
            data = json.dumps(dict(type=event, **fields))
            self.wfile.write(f"event: {event}\ndata: {data}\n\n".encode())


def run(args, env, cwd, data="", limit=15):
    with subprocess.Popen(
        args,
        cwd=cwd,
        env=env,
        text=True,
        start_new_session=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            out, _ = proc.communicate(data, timeout=limit)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=3)
            raise RuntimeError("client timed out") from None
        if proc.returncode:
            raise RuntimeError(
                f"{Path(args[0]).name} failed with exit {proc.returncode}"
            )
        return out


def exercise(
    name, root, env, mcp, marker, *, target=TARGET, query="ready", prompt=PROMPT
):
    if name == "custom":
        calls = [
            (
                "initialize",
                dict(
                    protocolVersion="2024-11-05",
                    capabilities={},
                    clientInfo=dict(name="sample", version="1"),
                ),
            ),
            ("notifications/initialized", {}),
            ("tools/call", dict(name="loop_search", arguments=dict(query=query))),
            ("tools/call", dict(name="loop_run", arguments=dict(target=target))),
        ]
        lines = [
            dict(jsonrpc="2.0", method=m, params=p, **({} if i == 1 else {"id": i}))
            for i, (m, p) in enumerate(calls)
        ]
        out = run(mcp, env, root, "".join(json.dumps(line) + "\n" for line in lines))
        replies = {r["id"]: r["result"] for r in map(json.loads, out.splitlines())}
        if (
            target not in replies[2]["content"][0]["text"]
            or marker not in replies[3]["content"][0]["text"]
        ):
            raise RuntimeError(
                "custom client did not receive the expected target and result"
            )
        return

    with HTTPServer(("127.0.0.1", 0), Stub) as server:
        server.target, server.query = target, query
        server.marker, server.found, server.verified, server.requests = (
            marker,
            False,
            False,
            0,
        )
        port = server.server_port
        url = f"http://127.0.0.1:{port}"
        # Only the synthetic endpoint and local Unix sockets are needed.
        policy = (
            "(version 1)(allow default)(deny network-outbound)"
            "(allow network-outbound (remote unix-socket)"
            f' (remote ip "localhost:{port}"))'
        )
        cmd = ["/usr/bin/sandbox-exec", "-p", policy, name]
        config = dict(command=mcp[0], args=mcp[1:])
        if name == "pi":
            pi = root / "pi"
            pi.mkdir()
            provider = dict(
                api="anthropic-messages",
                baseUrl=url,
                apiKey="synthetic",
                models=[dict(id="stub", name="stub")],
            )
            (pi / "models.json").write_text(
                json.dumps(dict(providers=dict(local=provider)))
            )
            (pi / "mcp.json").write_text(
                json.dumps(dict(mcpServers=dict(loop=dict(config, exposure="direct"))))
            )
            env = dict(env, PI_CODING_AGENT_DIR=str(pi), PI_OFFLINE="1")
            cmd += [
                "--offline",
                "--no-session",
                "--no-builtin-tools",
                "--no-skills",
                "--no-context-files",
                "--model",
                "local/stub",
                "-p",
                prompt,
            ]
        elif name == "claude":
            env = dict(
                env,
                CLAUDE_CONFIG_DIR=str(root / "claude"),
                ANTHROPIC_API_KEY="synthetic",
                ANTHROPIC_BASE_URL=url,
                CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                ENABLE_TOOL_SEARCH="false",
            )
            cmd += [
                "--bare",
                "--no-session-persistence",
                "--strict-mcp-config",
                "--mcp-config",
                json.dumps(dict(mcpServers=dict(loop=config))),
                "--allowedTools",
                "mcp__loop__loop_search,mcp__loop__loop_run",
                "--tools",
                "",
                "-p",
                prompt,
            ]
        elif name == "codex":
            codex = root / "codex"
            codex.mkdir()
            (codex / "config.toml").write_text(f"""
model_provider = "stub"
model = "gpt-5"
[model_providers.stub]
name = "stub"
base_url = "{url}/v1"
wire_api = "responses"
[mcp_servers.loop]
required = true
startup_timeout_sec = 15
enabled_tools = ["loop_search","loop_run"]
tools.loop_search.approval_mode = "approve"
tools.loop_run.approval_mode = "approve"
command = {json.dumps(mcp[0])}
args = {json.dumps(mcp[1:])}
""")
            env = dict(env, CODEX_HOME=str(codex))
            cmd += [
                "exec",
                "--ephemeral",
                "--skip-git-repo-check",
                "--sandbox",
                "read-only",
                prompt,
            ]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            run(cmd, env, root, limit=25)
        finally:
            server.shutdown()
        if not server.found or not server.verified:
            raise RuntimeError(f"{name} did not return the expected target and result")


def smoke(root, binary, clients, *, bound=False):
    env = dict(
        PATH=os.environ["PATH"], HOME=str(root), LANG="en_US.UTF-8", TMPDIR=str(root)
    )

    def loop(node, *args):
        return json.loads(
            run([binary, "--dir", str(root / node), "--json", *args], env, root)
        )

    with ExitStack() as cleanup:
        for node in ("sample", "caller"):
            loop(node, "up", "--name", node, "--no-relay")
            cleanup.callback(loop, node, "down")
        marker = secrets.token_hex(12)
        package = root / "fixture"
        package.mkdir()
        (package / "answer").write_text(marker)
        target = "station.ready" if bound else TARGET
        ready = dict(
            kind="cmd",
            name=target.split("/")[-1],
            description="Synthetic check",
            program="/bin/cat",
            fixedArgs=["./answer"],
            noArgs=True,
            capability=dict(effect="readOnly", safeToRetry=True),
        )
        manifest = dict(
            schemaVersion=1,
            name="fixture",
            version="1.0.0",
            files=["answer"],
            targets=[ready],
        )
        (package / "loop.json").write_text(json.dumps(manifest))
        loop("sample", "extension", "install", str(package))
        # Confirm calls use the provider's installed snapshot.
        (package / "answer").unlink()
        if bound:
            loop("sample", "network", "create")
            loop("sample", "network", "bind", "station", "local", "--ttl-secs", "600")
            ticket = loop("sample", "network", "invite", "caller")["ticket"]
            loop("caller", "network", "join", ticket, "--no-relay")
            loop(
                "sample", "allow", "caller", "--only", target,
                "--max-uses", str(len(clients)), "--ttl-secs", "300",
            )
        else:
            ticket = loop("sample", "invite")["ticket"]
            loop("caller", "join", ticket, "--name", "caller", "--no-relay")
            loop("sample", "allow", "caller", "--only", "ready")
        mcp = [
            binary,
            "mcp",
            "--dir",
            str(root / "caller"),
            "--cwd",
            str(root),
            "--no-relay",
            "--no-auto-start",
        ]
        if not bound:
            mcp.extend(["--peer", "sample"])
        for name in clients:
            exercise(name, root, env, mcp, marker, target=target)
            print(name, "PASS", target, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--loop", default="loop")
    parser.add_argument("--bound", action="store_true", help="Invoke by signed capability ID")
    parser.add_argument("clients", nargs="*", default=["custom"])
    args = parser.parse_args()
    binary = shutil.which(args.loop)
    if not binary:
        parser.error("Provide --loop /absolute/path/to/loop")
    for client in args.clients:
        if client not in {"custom", "claude", "pi", "codex"}:
            parser.error("Choose custom, pi, claude or codex")
        if client != "custom":
            if not Path("/usr/bin/sandbox-exec").is_file():
                parser.error("The native client tests require macOS sandbox-exec")
            if not shutil.which(client):
                parser.error(f"{client} must be on PATH")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="lp-") as tmp:
        smoke(
            Path(tmp).resolve(),
            str(Path(binary).resolve()),
            dict.fromkeys(args.clients),
            bound=args.bound,
        )
