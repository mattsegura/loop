"""Small browser adapter for the local Loop client. Never forward arbitrary RPC."""

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import shutil
from pathlib import Path
import secrets
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The binary embeds the reviewed client source rather than importing from cwd.
from loop_client import Owner
from loop_cloud import Cloud


class QuestionNotSent(ValueError):
    """Raised before dispatch only, so the UI can keep an editable draft."""


def require(condition, message="Request unavailable"):
    if not condition:
        raise ValueError(message)


def number(value, upper):
    require(type(value) is int and 1 <= value <= upper, "Invalid limit")
    return value


def message(value, limit):
    require(
        isinstance(value, str) and value.strip() and len(value.encode()) <= limit,
        f"Enter a message of up to {limit} UTF-8 bytes.",
    )
    return value


def select(row, *keys):
    return {key: row[key] for key in keys if key in row}


class Console:
    def __init__(self, client, options):
        self.loop = client
        self.options = options
        self.mode = "owner"
        self.peer = self.target = None
        for mode in ("display", "review", "companion", "questions"):
            selection = getattr(options, mode)
            if selection:
                self.mode = mode
                if mode == "questions":
                    require(re.fullmatch("[0-9a-f]{64}", selection), "Use the full verified endpoint")
                    self.peer = selection
                    require(
                        client.offers(self.peer).get("acceptsRequests") is True,
                        "The recipient must enable questions from this device first.",
                    )
                elif mode != "display":
                    self.peer, self.target = selection.split("/", 1)
                    require(
                        re.fullmatch("[0-9a-f]{64}", self.peer)
                        and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", self.target),
                        "Use full verified endpoint/action",
                    )
        self.cloud = Cloud() if options.cloud and self.mode == "owner" else None
        self.session = secrets.token_hex(16)
        self.owner = client.identity()["endpointId"]
        self.offer = None
        if self.mode in ("review", "companion"):
            source = (
                client.inbox() if self.mode == "review" else client.offers(self.peer)
            )
            self.offer = next(
                (
                    o["offer"]
                    for o in source["offers"]
                    if o["target"] == self.target
                    and (self.mode == "companion" or o["peer"] == self.peer)
                ),
                None,
            )
            require(self.offer, "Publish an offer for this exact key and action first")
        self.seen = set()
        self.preview = None
        self.lock = threading.Lock()

    def cli(self, *args, data=""):
        cmd = [
            os.environ["LOOP_WORKFLOW_BIN"],
            "--dir",
            os.environ["LOOP_DIR"],
            "--json",
            *args,
        ]
        result = subprocess.run(
            cmd, input=data, capture_output=True, text=True, timeout=75
        )
        if result.returncode and args[0] != "inventory":
            raise ValueError(
                "Operation did not complete. Inspect the original operation before retrying."
            )
        return json.loads(result.stdout)

    def requests(self):
        inbox = self.loop.inbox()
        if self.mode == "review":
            return {
                "requests": [
                    r
                    for r in inbox["requests"]
                    if not r.get("person")
                    and r["peer"] == self.peer
                    and r["target"] == self.target
                    and r["offer"] == self.offer
                    and r["execute"]
                ],
                "offers": [],
            }
        return inbox

    def snapshot(self):
        if self.mode == "questions":
            return dict(mode=self.mode, peer=self.peer)
        if self.mode == "companion":
            offers = self.loop.offers(self.peer)["offers"]
            return dict(
                mode=self.mode,
                peer=self.peer,
                target=self.target,
                offers=[
                    select(o, "offer", "target")
                    for o in offers
                    if o["target"] == self.target and o["offer"] == self.offer
                ],
            )
        data = self.requests()
        if self.mode == "review":
            return dict(mode=self.mode, peer=self.peer, target=self.target, **data)
        devices = self.loop.devices()
        if self.mode == "display":
            return dict(
                mode=self.mode,
                devices=len(devices),
                waiting=sum(r["status"] == "waiting" for r in data["requests"]),
                offers=len(data["offers"]),
                activity=len(data["requests"]),
            )
        access = self.loop.access()
        local = self.loop.rpc("map", cwd=self.loop.cwd, peer="local")["targets"]
        tools = [
            select(t, "name", "summary", "kind", "allowArgs")
            for t in local
            if t["location"] == "local"
            and t["kind"] == "cmd"
            and not t["allowArgs"]
            and not t.get("capability", {}).get("class")
        ]
        return dict(
            mode=self.mode,
            name=self.loop.identity()["name"],
            owner=self.owner,
            **data,
            devices=devices,
            access=access["access"],
            revision=access["stateRevision"],
            tools=tools,
            cloud=self.options.cloud,
        )

    def handle(self, body):
        require(isinstance(body, dict))
        op = body.get("op")
        require(isinstance(op, str))
        require(
            self.owner == self.loop.identity()["endpointId"],
            "The local identity changed. Restart the console.",
        )
        if op == "snapshot":
            return self.snapshot()
        require(self.mode != "display")
        if op in ("receive", "ask-person", "person-status", "cancel-person"):
            guest = self.mode == "questions"
            require(self.mode == "owner" or guest and op != "receive")
            if guest:
                require(body.get("peer", self.peer) == self.peer)
            peer = self.peer if guest else body["peer"]
            require(re.fullmatch("[0-9a-f]{64}", peer))
            if op == "receive":
                require(type(body["enabled"]) is bool)
                return self.loop.receive(peer, body["enabled"])
            operation = body["id"]
            require(re.fullmatch("[a-f0-9-]{16,64}" if guest else "[a-zA-Z0-9.:_-]{1,128}", operation))
            if guest:
                operation = hashlib.sha256(
                    (self.session + operation).encode()
                ).hexdigest()
            if op == "ask-person":
                prefix = "[Guest using a private link]\n" if guest else ""
                try:
                    question = prefix + message(body["text"], 4096 - len(prefix))
                except ValueError as exc:
                    raise QuestionNotSent(str(exc)) from exc
                try:
                    accepts = self.loop.offers(peer).get("acceptsRequests") is True
                except (ValueError, OSError) as exc:
                    raise QuestionNotSent(
                        "Unable to reach the recipient. Your question has not been sent."
                    ) from exc
                if not accepts:
                    raise QuestionNotSent(
                        "This device is not accepting questions from you. Ask its owner to enable them in People."
                    )
                report = self.loop.ask_person(peer, operation, question)
            elif op == "cancel-person":
                report = self.loop.cancel_person(peer, operation)
            else:
                report = self.loop.person_status(peer, operation)
            if guest:
                return select(report, "status", "created", "decisionDeadline", "result")
            return report
        if op in ("ask", "status", "cancel", "run"):
            require(self.mode in ("companion", "owner"))
            peer, target = (
                (self.peer, self.target)
                if self.mode == "companion"
                else (body["peer"], body["target"])
            )
            require(
                re.fullmatch("[0-9a-f]{64}", peer)
                and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target)
            )
            operation = body["id"]
            require(re.fullmatch("[a-f0-9-]{16,64}", operation))
            if self.mode == "companion":
                operation = hashlib.sha256(
                    (self.session + operation).encode()
                ).hexdigest()
            if op == "ask":
                text = body.get("input")
                require(
                    text is None or isinstance(text, str) and len(text.encode()) <= 4096
                )
                if self.mode == "companion":
                    require(
                        body["offer"] == self.offer,
                        "This link is for a different offer",
                    )
                    require(
                        text is not None,
                        "Companion requests must be for one exact input",
                    )
                return self.loop.ask(peer, target, body["offer"], operation, text=text)
            if op == "run":
                require(self.mode == "owner")
                text = body["input"]
                require(isinstance(text, str) and len(text.encode()) <= 4096)
                mapping = self.loop.rpc("map", cwd=self.loop.cwd, peer=peer)
                require(
                    any(
                        t["location"] == "remote"
                        and t["name"] == target
                        and t["kind"] == "cmd"
                        and not t["allowArgs"]
                        and not t.get("capability", {}).get("class")
                        for t in mapping["targets"]
                    )
                )
                return self.cli(
                    "run",
                    "--operation-id",
                    operation,
                    "--stdin",
                    f"{peer}/{target}",
                    data=text,
                )
            return getattr(self.loop, op)(peer, target, operation)
        if op in ("review", "decline", "once", "approve", "reply"):
            ticket = body["ticket"]
            require(self.mode in ("review", "owner"))
            if self.mode == "review":
                require(
                    op not in ("approve", "reply")
                    and any(r["ticket"] == ticket for r in self.requests()["requests"])
                )
            review = self.loop.review(ticket)
            if op == "review":
                if self.mode == "review":
                    review = select(
                        review,
                        "ticket",
                        "target",
                        "peer",
                        "input",
                        "execute",
                        "created",
                        "status",
                        "decisionDeadline",
                    )
                if review["status"] == "waiting":
                    with self.lock:
                        self.seen.add(ticket)
                return review
            if review["status"] != "waiting":
                with self.lock:
                    self.seen.discard(ticket)
                raise ValueError(
                    f"Request status changed to {review['status']}. Close this window and refresh the Inbox."
                )
            if op == "reply":
                require(review.get("person") is True)
                answer = message(body["text"], 16384)
            elif op != "decline":
                require(not review.get("person"))
            with self.lock:
                require(ticket in self.seen, "Review this request first")
                self.seen.remove(ticket)
            if op == "reply":
                return self.loop.reply(ticket, answer)
            if op == "decline":
                return self.loop.decline(ticket)
            if op == "once":
                return self.loop.run_once(ticket)
            return self.loop.approve(
                ticket,
                uses=number(body["uses"], 100),
                seconds=number(body["seconds"], 86400),
            )
        require(self.mode == "owner")
        if op == "home":
            return self.cli("home")
        if op == "outbox":
            return self.loop.rpc("outbox", action={"kind": "list"})
        if op == "stop-queue":
            require(re.fullmatch("[a-zA-Z0-9.:_-]{1,128}", body["id"]))
            return self.loop.rpc("outbox", action={"kind": "stop", "id": body["id"]})
        if op == "queue":
            require(re.fullmatch("[a-f0-9]{64}", body["peer"]))
            require(re.fullmatch("[a-f0-9]{32}", body["id"]))
            count = number(body["count"], 30)
            every = body["every"]
            require(
                type(every) is int
                and (every == 0 if count == 1 else 3600 <= every <= 604800),
                "Repeat 2–30 times, at intervals of one hour to seven days.",
            )
            return self.loop.rpc(
                "outbox",
                action=dict(
                    kind="queue",
                    cwd=self.loop.cwd,
                    peer=body["peer"],
                    id=body["id"],
                    text=message(body["text"], 4096),
                    count=count,
                    every=every,
                ),
            )
        if op == "follow-up":
            target = body["target"]
            require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target))
            require(
                body.get("revision") == self.loop.access()["stateRevision"],
                "Access changed. Refresh and review again.",
            )
            return self.loop.follow_up(body["ticket"], target)
        if op.startswith("cloud-"):
            require(self.cloud is not None and self.cloud.configured, "Configure LOOP_HUB_URL and a Hub token, then start the owner console with --cloud.")
            if op == "cloud-tools":
                return self.cloud.tools(body["connection"])
            if op == "cloud-inspect":
                return self.cloud.inspect(body["connection"], body["tool"])
            if op == "cloud-preview":
                return self.cloud.preview(body["connection"], body["tool"], body["arguments"])
            if op == "cloud-run":
                return self.cloud.run(body["token"])
            raise ValueError("Unknown Cloud action")
        if op == "preview":
            name, description, program, args = (
                body["target"],
                body["description"],
                body["program"],
                body["args"],
            )
            require(
                isinstance(program, str)
                and isinstance(args, list)
                and len(args) <= 64
                and all(isinstance(v, str) for v in args)
            )
            resolved = shutil.which(program)
            require(resolved, "No such executable on this provider")
            path = Path(resolved).resolve(strict=True)
            manifest = dict(
                name=name,
                description=description,
                program=str(path),
                fixedArgs=args,
                shareMode="manual",
            )
            check = self.loop.add_private(manifest, check=True)
            require(not check["visibleTo"], "Private registration required")
            token = secrets.token_hex(16)
            with self.lock:
                self.preview = (token, manifest, path.stat())
            return {"token": token, "action": manifest, "review": check}
        if op == "connect":
            with self.lock:
                require(
                    self.preview and self.preview[0] == body["token"],
                    "Review this action first",
                )
                _, manifest, stat = self.preview
                self.preview = None
            require(
                Path(manifest["program"]).stat() == stat,
                "Executable changed. Review again.",
            )
            return self.loop.add_private(manifest, check=False)
        if op == "inventory":
            if self.cloud and self.cloud.configured:
                try:
                    catalog = self.cloud.connections()
                except (ValueError, OSError, KeyError, TypeError, http.client.HTTPException):
                    report = self.cli("inventory")
                    report["loop-cloud"] = {"status": "unavailable"}
                    return report
                return self.cli("inventory", "--cloud-stdin", data=json.dumps(catalog))
            return self.cli("inventory", *(["--cloud"] if self.options.cloud else []))
        if op == "invite":
            return self.loop.invitation()
        if op == "join":
            ticket = body["invitation"].strip()
            require(
                ticket.startswith(("loop1_", "loopconnect://join/"))
                and len(ticket) < 8192,
                "Use a personal contact invitation",
            )
            return select(
                self.cli("join", "-", data=ticket),
                "hostName",
                "hostEndpointId",
                "hostApprovalStatus",
            )
        peer = body["peer"]
        require(re.fullmatch("[0-9a-f]{64}", peer))
        if op == "discover":
            result = self.loop.offers(peer)
            result["granted"] = [
                select(t, "name", "summary")
                for t in self.loop.rpc("map", cwd=self.loop.cwd, peer=peer)["targets"]
                if t["location"] == "remote"
                and t["kind"] == "cmd"
                and not t["allowArgs"]
                and not t.get("capability", {}).get("class")
            ]
            return result
        target = body["target"]
        require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target))
        access = self.loop.access()
        require(
            body.get("revision") == access["stateRevision"],
            "Access changed. Refresh and review again.",
        )
        if op == "grant":
            require(any(t["name"] == target for t in self.snapshot()["tools"]))
            require(
                not any(
                    target in p["grants"]
                    for p in access["access"]
                    if p["deviceId"]
                    == next(
                        d["deviceId"]
                        for d in self.loop.devices()
                        if d["endpointId"] == peer
                    )
                ),
                "An existing share must be reviewed separately",
            )
            return self.loop.grant(
                peer,
                target,
                number(body["uses"], 100),
                number(body["seconds"], 86400),
                access["stateRevision"],
            )
        if op in ("publish", "hide"):
            return getattr(self.loop, op)(peer, target)
        if op in ("pause", "resume", "revoke", "reduce"):
            return self.loop.manage(
                peer,
                target,
                op,
                remaining=number(body["remaining"], 2**32 - 1)
                if op == "reduce"
                else None,
            )
        raise ValueError("Unknown operation")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, content, mime="application/json"):
        data = content.encode()
        self.send_response(code)
        if self.path == "/api" and code == 200:
            remaining = max(0, int((self.server.deadline - time.monotonic()) * 1000))
            self.send_header("X-Loop-Remaining-Ms", str(remaining))
        for key, value in {
            "Content-Type": mime + "; charset=utf-8",
            "Content-Length": str(len(data)),
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        }.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def host_ok(self):
        return self.headers.get_all("Host") == [self.server.authority]

    def do_GET(self):
        if not self.host_ok() or self.path not in self.server.assets:
            return self.reply(404, "{}")
        mime, body = self.server.assets[self.path]
        self.reply(200, body, mime)

    def do_POST(self):
        server = self.server
        if (
            self.path != "/api"
            or not self.host_ok()
            or time.monotonic() >= server.deadline
            or self.headers.get_all("Origin") != [server.origin]
            or self.headers.get_content_type() != "application/json"
            or not hmac.compare_digest(
                self.headers.get("Authorization", "").encode(), server.auth
            )
        ):
            return self.reply(403, "{}")
        try:
            length = int(self.headers.get("Content-Length", 0))
            require(0 < length <= 32768 and not self.headers.get("Transfer-Encoding"))
            data = json.loads(self.rfile.read(length))
            result = server.console.handle(data)
            self.reply(200, json.dumps(result))
        except QuestionNotSent as exc:
            self.reply(400, json.dumps(dict(code="question_not_sent", error=str(exc))))
        except (
            ValueError,
            TypeError,
            KeyError,
            StopIteration,
            TimeoutError,
            http.client.HTTPException,
            subprocess.SubprocessError,
            OSError,
        ) as exc:
            error = (
                str(exc)
                if type(exc) is ValueError
                else "Unable to complete. Check the connection and original operation."
            )
            self.reply(400, json.dumps(dict(error=error[:280])))


class Server(ThreadingHTTPServer):
    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(8)
        if self.tls:
            conn = self.tls.wrap_socket(
                conn, server_side=True, do_handshake_on_connect=False
            )
        return conn, addr


def main():
    INDEX, CSS, JS = (
        os.environ.pop("LOOP_CONSOLE_" + key) for key in ("INDEX", "CSS", "JS")
    )
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--review")
    group.add_argument("--companion")
    group.add_argument("--questions")
    group.add_argument("--display", action="store_true")
    parser.add_argument("--cloud", action="store_true")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--minutes", type=int, default=30)
    args = parser.parse_args()
    ip = ipaddress.IPv4Address(args.listen)
    require(1 <= args.minutes <= 120, "Supply a lifetime of 1–120 minutes")
    console = Console(Owner(os.environ["LOOP_SOCKET"]), args)
    tls = None
    if not ip.is_loopback:
        networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        require(
            console.mode != "owner"
            and any(ip in ipaddress.IPv4Network(net) for net in networks)
            and args.cert
            and args.key,
            "Only restricted views with HTTPS on a specific private address can leave loopback",
        )
    if args.cert is not None or args.key is not None:
        require(args.cert and args.key, "Supply both --cert and --key for HTTPS")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(args.cert, args.key)
    with Server((str(ip), 0), Handler) as server:
        server.console = console
        server.assets = {
            "/": ("text/html", INDEX),
            "/style.css": ("text/css", CSS),
            "/app.js": ("text/javascript", JS),
        }
        server.tls = tls
        server.authority = f"{ip}:{server.server_port}"
        server.origin = ("https" if tls else "http") + "://" + server.authority
        token = secrets.token_urlsafe(32)
        server.auth = ("Bearer " + token).encode()
        server.deadline = time.monotonic() + args.minutes * 60
        server.timeout = 0.5
        print(
            f"Private {console.mode} link · expires in {args.minutes} minutes. Stop with Ctrl+C.",
            flush=True,
        )
        print(f"{server.origin}/#{token}", flush=True)
        while time.monotonic() < server.deadline:
            server.handle_request()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as e:
        raise SystemExit(str(e))
