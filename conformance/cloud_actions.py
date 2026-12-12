"""Exercise the Core owner's optional Hub connector against a synthetic local API."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
import sys
import threading

fixtures = runpy.run_path(str(Path(__file__).with_name("console.py")))
Pair, Session = fixtures["Pair"], fixtures["Session"]


class Hub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.headers["Authorization"] == "Bearer fake-synthetic"
        args = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["arguments"]
        method = self.path.split("/")[-2]
        if method == "loop__search":
            result = dict(total=1, connections=[dict(id="weather", name="Station", toolCount=1)])
        elif args.get("type") == "connection":
            result = dict(id="weather", enabled=True, connected=True, tools=["weather__temperature"],
                          accountId=self.server.account)
        elif args.get("type") == "tool":
            result = dict(tool="weather__temperature", inputSchema={"type": "object"},
                          approvalPolicy={"decision": self.server.policy})
        else:
            assert method == "loop__run" and args["tool"] == "weather__temperature"
            self.server.calls.append(args)
            result = {"temp": 25}
        data = json.dumps({"text": json.dumps(result)}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


with ExitStack() as stack:
    server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Hub))
    server.account, server.policy, server.calls = "demo", "allow", []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    pair = Pair(stack, Path(sys.argv[1]).resolve())
    pair.pair("fixture")
    pair.env.update(LOOP_HUB_URL="http://127.0.0.1:" + str(server.server_port),
                    LOOP_HUB_TOKEN="fake-synthetic")
    owner = Session(pair, "studio", "--cloud")
    local = Session(pair, "studio")
    limited = Session(pair, "studio", "--cloud", "--display")
    for client in [local, limited]:
        client.api("cloud-tools", 400, connection="weather")
    assert owner.api("inventory")["loop-cloud"]["connections"][0]["id"] == "weather"
    tools = owner.api("cloud-tools", connection="weather")
    assert tools["tools"] == ["weather__temperature"]
    fields = dict(connection="weather", tool=tools["tools"][0])
    assert owner.api("cloud-inspect", **fields)["inputSchema"]["type"] == "object"
    owner.api("cloud-preview", 400, **fields, arguments={"x": "{{vault.invalid}}"})
    owner.api("cloud-preview", 400, connection="weather", tool="different__temperature", arguments={})
    preview = lambda: owner.api("cloud-preview", **fields, arguments={"city": "demo"})["token"]
    ticket = preview()
    server.account = "changed"
    owner.api("cloud-run", 400, token=ticket)
    ticket = preview()
    server.policy = "deny"
    owner.api("cloud-run", 400, token=ticket)
    assert not server.calls
    server.policy = "allow"
    ticket = preview()
    assert json.loads(owner.api("cloud-run", token=ticket)["text"]) == {"temp": 25}
    owner.api("cloud-run", 400, token=ticket)
    assert server.calls == [dict(tool=fields["tool"], arguments={"city": "demo"})]
    print("PASS owner-only inventory, exact Cloud tool and input, policy and account changes, no replay")
