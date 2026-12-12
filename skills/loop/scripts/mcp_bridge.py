"""Provider-side MCP adapter. Only the reviewed tool names cross the pipe."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from urllib.parse import urlsplit

LIMIT = 4 * 1024 * 1024
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
REGISTRIES = {
    "pi": (".pi/agent/mcp.json", "mcpServers"),
    "claude": (".claude.json", "mcpServers"),
    "cursor": (".cursor/mcp.json", "mcpServers"),
    "opencode": (".config/opencode/opencode.json", "mcp"),
    "codex": (".codex/config.toml", "mcp_servers"),
}


class Refused(Exception):
    """Safe owner-facing diagnostic. Never include upstream response text."""


def require(ok, reason="The selected MCP source is unavailable or unsupported."):
    if not ok:
        raise Refused(reason)


def fingerprint(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def matches(query, value):
    def tokens(s):
        return re.findall("[a-z0-9]+", s.lower())

    words, candidate = tokens(query), tokens(value)
    return bool(words) and candidate[: len(words)] == words


def registry(agent):
    path, key = REGISTRIES[agent]
    with (Path.home() / path).open("rb") as f:
        data = f.read(LIMIT + 1)
    require(len(data) <= LIMIT)
    if path.endswith(".toml"):
        import tomllib  # Python 3.11+ for this registry only

        config = tomllib.loads(data.decode())
    else:
        config = json.loads(data)
    return config.get(key, {})


def discover(query):
    sources, routers, skipped = [], [], []
    for agent in REGISTRIES:
        try:
            for key, entry in registry(agent).items():
                if (
                    not NAME.fullmatch(key)
                    or not isinstance(entry, dict)
                    or entry.get("enabled") is False
                    or entry.get("disabled")
                ):
                    continue
                ref = f"{agent}:{key}"
                if entry.get("url") == "https://useloop.sh/mcp":
                    routers.append(ref)
                elif matches(query, key):
                    sources.append(ref)
        except FileNotFoundError:
            pass
        except (ImportError, OSError, ValueError, TypeError, AttributeError, Refused):
            skipped.append(agent)
    return dict(servers=sources, cloudSources=routers, skippedRegistries=skipped)


def source(ref):
    agent, key = ref.split(":", 1)
    require(
        agent in REGISTRIES and NAME.fullmatch(key),
        "Choose an agent:server from discovery.",
    )
    entry = registry(agent)[key]
    require(
        entry.get("enabled", True) is True and not entry.get("disabled"),
        "The selected server is disabled.",
    )
    require(
        not any(
            key in entry
            for key in (
                "enabled_tools",
                "disabled_tools",
                "enabledTools",
                "disabledTools",
                "tools",
            )
        ),
        "This registration has agent-specific tool rules. Use a separately scoped server.",
    )
    if "url" in entry:
        url = urlsplit(entry["url"])
        headers = entry.get("headers", entry.get("http_headers", {}))
        require(
            url.scheme == "https"
            and url.hostname
            and url.username is None
            and not url.query
            and not url.fragment
            and not entry.get("command")
            and not any(
                k in entry
                for k in ("bearer_token_env_var", "env_http_headers", "oauth")
            )
            and all(
                k.lower() == "authorization"
                and re.fullmatch(r"Bearer [!-~]+", v)
                and "$" not in v
                and "{" not in v
                for k, v in headers.items()
            ),
            "Use a configured HTTPS server with a fixed URL and optional bearer authorization.",
        )
        cloud = entry["url"] == "https://useloop.sh/mcp"
        require(cloud or url.hostname != "useloop.sh")
        return entry, "cloud" if cloud else "https", url.hostname

    # Only explicitly selected, installed executables. Never resolve a bare
    # command via a peer's PATH, start a shell, or pass a peer-supplied argument.
    program = entry.get("command")
    require(
        isinstance(program, str)
        and Path(program).is_absolute()
        and Path(program).is_file()
        and os.access(program, os.X_OK)
        and not entry.get("cwd")
        and not entry.get("env_vars")
        and isinstance(entry.get("args", []), list)
        and all(isinstance(a, str) for a in entry.get("args", [])),
        "Stdio requires a trusted absolute executable and fixed arguments.",
    )
    return entry, "stdio", Path(program).name


class Client:
    def __init__(self, entry, kind):
        self.proc = None
        self.seq = 0
        if kind == "stdio":
            env = {
                k: os.environ[k]
                for k in ("PATH", "HOME", "LANG", "TMPDIR")
                if k in os.environ
            }
            env.update(entry.get("env", {}))
            self.proc = subprocess.Popen(
                [entry["command"], *entry.get("args", [])],
                cwd=Path.home(),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        else:
            self.url = urlsplit(entry["url"])
            self.headers = {
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                **entry.get("headers", entry.get("http_headers", {})),
            }

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.proc:
            self.proc.stdin.close()
            self.proc.stdout.close()
            try:
                self.proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)

    def initialize(self):
        version = self.rpc(
            "initialize",
            dict(
                protocolVersion="2025-06-18",
                capabilities={},
                clientInfo=dict(name="loop", version="1"),
            ),
        )["protocolVersion"]
        require(version in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"))
        if not self.proc:
            self.headers["MCP-Protocol-Version"] = version
        self.rpc("notifications/initialized", {}, notify=True)

    def post(self, payload, notify):
        # http.client never follows redirects or consults ambient proxy settings.
        conn = http.client.HTTPSConnection(self.url.hostname, self.url.port, timeout=10)
        try:
            conn.request("POST", self.url.path or "/", payload, self.headers)
            response = conn.getresponse()
            require(
                response.status in ((200, 202, 204) if notify else (200,)),
                "MCP request refused. Check the existing agent connection.",
            )
            session = response.getheader("Mcp-Session-Id")
            if session:
                self.headers["Mcp-Session-Id"] = session
            if notify:
                return
            if (
                response.getheader("Content-Type", "").split(";")[0].strip()
                == "text/event-stream"
            ):
                return self.read_reply(response, sse=True)
            body = response.read(LIMIT + 1)
            require(len(body) <= LIMIT)
            return json.loads(body)
        finally:
            conn.close()

    def read_reply(self, stream, sse=False):
        remaining, data = LIMIT, []
        while remaining:
            line = stream.readline(remaining + 1)
            require(line and len(line) <= remaining)
            remaining -= len(line)
            if sse:
                if line.startswith(b"data:"):
                    data.append(line[5:].lstrip())
                if line.strip() or not data:
                    continue
                line, data = b"".join(data), []
            msg = json.loads(line)
            if msg.get("id") == self.seq and "method" not in msg:
                return msg
        raise Refused("MCP reply exceeded the size limit.")

    def rpc(self, method, params, notify=False):
        self.seq += 1
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            msg["id"] = self.seq
        data = json.dumps(msg, allow_nan=False).encode()
        if self.proc:
            self.proc.stdin.write(data + b"\n")
            self.proc.stdin.flush()
            reply = None if notify else self.read_reply(self.proc.stdout)
        else:
            reply = self.post(data, notify)
        if not notify:
            require(
                reply.get("id") == self.seq
                and "error" not in reply
                and isinstance(reply.get("result"), dict)
            )
            return reply["result"]

    def call(self, tool, args):
        return self.rpc("tools/call", dict(name=tool, arguments=args))

    def metadata(self, method, **args):
        result = self.call(method, args)
        require(
            not result.get("isError"),
            "Check the connection and tool policy in Loop Cloud.",
        )
        return json.loads(result["content"][0]["text"])


def connection(client, query, exact, *, complete=False):
    if not exact:
        found = []
        for offset in range(0, 500, 50):
            page = client.metadata(
                "loop__search", type="connections", limit=50, offset=offset
            )
            rows = page["connections"]
            found.extend(
                c["id"]
                for c in rows
                if matches(query, c["id"]) or matches(query, c["name"])
            )
            if offset + len(rows) >= page["total"]:
                break
            require(
                len(rows) == 50, "Partial results. Choose an exact --connection ID."
            )
        else:
            raise Refused("Choose an exact --connection ID.")
        require(len(found) == 1, "No unique match. Choose an exact --connection ID.")
        exact = found[0]
    require(NAME.fullmatch(exact) and "__" not in exact)
    info = client.metadata("loop__inspect", type="connection", id=exact)
    require(
        info["id"] == exact and info["enabled"] is True and info["connected"] is True,
        "The selected connection is disabled or offline.",
    )
    prefix = exact + "__"
    origin = {k: info.get(k) for k in ("id", "url", "command", "transport")}
    tools = {n[len(prefix) :]: None for n in info["tools"] if n.startswith(prefix)}
    if complete:
        require(
            info.get("enabledToolCount") == info.get("toolCount") == len(tools),
            "The catalog is incomplete or includes disabled tools. Select exact tools with --only.",
        )
    return exact, tools, fingerprint(origin)


def direct_tools(client):
    tools, params = {}, {}
    for _ in range(16):
        page = client.rpc("tools/list", params)
        for tool in page["tools"]:
            require(tool["name"] not in tools)
            tools[tool["name"]] = tool
        if not page.get("nextCursor"):
            return tools
        params = dict(cursor=page["nextCursor"])
    raise Refused("Too many tool pages.")


def cloud_descriptions(client, names):
    # Large catalog replies can be replaced with a text preview and a spill
    # reference. Only split read-only metadata queries, never replay a call.
    if len(names) == 1:
        return [client.metadata("loop__inspect", type="tool", id=names[0])]
    try:
        return client.metadata("loop__inspect", type="tool", ids=names)["items"]
    except json.JSONDecodeError:
        mid = len(names) // 2
        return cloud_descriptions(client, names[:mid]) + cloud_descriptions(
            client, names[mid:]
        )


def describe(client, conn, tools, selected):
    result = []
    if conn and selected:
        full = [conn + "__" + name for name in selected]
        require(
            all(NAME.fullmatch(n) and n in tools for n in selected),
            "Choose exact tools from the selected connection.",
        )
        items = []
        for start in range(0, len(full), 8):
            items.extend(cloud_descriptions(client, full[start : start + 8]))
        require(len(items) == len(full) and {t["tool"] for t in items} == set(full))
        tools = {t["tool"][len(conn) + 2 :]: t for t in items}
    for name in selected:
        require(
            NAME.fullmatch(name) and name in tools and not name.startswith("loop__"),
            "Choose an exact tool from the selected connection.",
        )
        item = tools[name]
        if conn:
            require(
                (item.get("approvalPolicy") or {}).get("decision")
                not in ("deny", "blocked"),
                "Loop Cloud policy denies this tool.",
            )
        require(isinstance(item.get("inputSchema"), dict))
        result.append(
            dict(
                name=name,
                **{
                    k: item[k]
                    for k in ("description", "inputSchema", "annotations")
                    if k in item
                },
            )
        )
    return result


def prepare(request):
    entry, kind, destination = source(request["source"])
    selected = request["only"]
    with Client(entry, kind) as client:
        client.initialize()
        conn = request.get("connection")
        if kind == "cloud":
            conn, tools, origin = connection(
                client, request["name"], conn, complete=request.get("allTools", False)
            )
        else:
            require(not conn, "--connection requires a Loop Cloud source.")
            tools, origin = direct_tools(client), None
        if request.get("allTools"):
            require(tools and not selected, "Select an existing, nonempty source.")
            selected = sorted(tools)  # A snapshot of exact names, never a wildcard.
        schemas = describe(client, conn, tools, selected)
        require(len(json.dumps(schemas)) <= LIMIT, "Select a smaller group of tools.")
    result = dict(
        source=request["source"],
        transport=kind,
        destination=destination,
        connection=conn,
    )
    if selected:
        result.update(
            only=selected,
            toolReview=[
                dict(
                    name=t["name"],
                    required=[
                        n
                        for n in t["inputSchema"].get("required", [])
                        if isinstance(n, str) and NAME.fullmatch(n)
                    ],
                    hints={
                        k: v
                        for k, v in (t.get("annotations") or {}).items()
                        if k
                        in (
                            "readOnlyHint",
                            "destructiveHint",
                            "idempotentHint",
                            "openWorldHint",
                        )
                        and type(v) is bool
                    },
                )
                for t in schemas
            ],
            originDigest=origin,
            sourceDigest=fingerprint(entry),
            schemaDigest=fingerprint(schemas),
        )
    else:
        result["tools"] = sorted(
            n for n in tools if NAME.fullmatch(n) and not n.startswith("loop__")
        )
    return result


def dispatch(plan, msg):
    method = msg.get("method")
    if method == "initialize":
        return dict(
            protocolVersion="2024-11-05",
            capabilities=dict(tools={}),
            serverInfo=dict(name="loop-bridge", version="1"),
        )
    if method == "ping":
        return {}
    require(method in ("tools/list", "tools/call"))
    conn = plan["connection"]
    if method == "tools/call":
        params = msg["params"]
        name, args = params["name"], params.get("arguments", {})
        require(name in plan["only"] and isinstance(args, dict))
        # Cloud can interpolate vault references, including in nested input.
        require(not conn or "{{" not in json.dumps(args, ensure_ascii=False))
    entry, kind, _ = source(plan["source"])
    require(fingerprint(entry) == plan["sourceDigest"])
    with Client(entry, kind) as client:
        client.initialize()
        if conn:
            _, tools, origin = connection(client, "", conn)
            require(origin == plan["originDigest"])
        else:
            tools = direct_tools(client)
        schemas = describe(client, conn, tools, plan["only"])
        require(fingerprint(schemas) == plan["schemaDigest"])
        if method == "tools/list":
            return {"tools": schemas}
        # Once dispatch starts a lost response does not prove non-execution.
        # Do not retry or turn it into a pre-execution JSON-RPC rejection.
        try:
            if conn:
                return client.call(
                    "loop__run", dict(tool=conn + "__" + name, arguments=args)
                )
            return client.call(name, args)
        except Exception:
            return dict(
                isError=True,
                content=[
                    dict(
                        type="text",
                        text="Outcome unknown. Check the provider before retrying.",
                    )
                ],
            )


def serve(plan):
    while True:
        line = sys.stdin.buffer.readline(LIMIT + 1)
        if not line or len(line) > LIMIT:
            return
        reply = dict(jsonrpc="2.0", id=None)
        try:
            msg = json.loads(line)
            require(isinstance(msg, dict) and msg.get("jsonrpc") == "2.0")
            if "id" not in msg:
                continue
            require(type(msg["id"]) in (str, int))
            reply["id"] = msg["id"]
            signal.alarm(30)
            reply["result"] = dispatch(plan, msg)
        except Exception:
            reply["error"] = dict(
                code=-32000,
                message="Tool not permitted or source unavailable. Check with the provider before retrying.",
            )
        finally:
            signal.alarm(0)
        print(json.dumps(reply, allow_nan=False), flush=True)


def timeout(*_):
    raise TimeoutError()


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, timeout)
    try:
        if sys.argv[1] == "serve":
            serve(json.loads(Path(sys.argv[2]).read_text()))
        elif sys.argv[1] == "discover":
            print(json.dumps(discover(sys.argv[2])))
        elif sys.argv[1] == "prepare":
            signal.alarm(40)
            print(json.dumps(prepare(json.load(sys.stdin))))
    except Exception as error:
        reason = (
            str(error)
            if isinstance(error, Refused)
            else "Check the configured MCP server, authorization and Python version."
        )
        print(json.dumps(dict(error=reason)))
        sys.exit(1)
