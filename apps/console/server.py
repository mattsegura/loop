"""Browser adapter for the local Loop client. Never forward arbitrary RPC."""

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# The binary embeds the reviewed client source rather than importing from cwd.
from loop_client import Owner
from loop_cloud import Cloud

MAX_TEXT = 4096
MAX_STRUCTURED = 32768
MAX_RESULT = 16384


class RequestNotSent(ValueError):
    """Raised before dispatch only, so the UI can keep an editable draft."""


def require(condition, message="Request unavailable"):
    if not condition:
        raise ValueError(message)


def number(value, upper):
    require(type(value) is int and 1 <= value <= upper, "Invalid limit")
    return value


def text_value(value, limit):
    require(
        isinstance(value, str) and value.strip() and len(value.encode()) <= limit,
        f"Enter nonempty text up to {limit} UTF-8 bytes.",
    )
    return value


def payload_value(value, structured=False):
    if isinstance(value, str):
        limit = MAX_STRUCTURED if structured else MAX_TEXT
        require(len(value.encode()) <= limit, f"Input exceeds {limit} UTF-8 bytes.")
        return value
    if isinstance(value, dict):
        raw = json.dumps(value, allow_nan=False)
        limit = MAX_STRUCTURED if structured else MAX_TEXT
        require(len(raw.encode()) <= limit, f"JSON input exceeds {limit} bytes.")
        return value
    raise ValueError("Provide text or a JSON object.")


def select(row, *keys):
    return {key: row[key] for key in keys if key in row}


def trust_tier(kind, allow_args):
    if kind == "cmd" and not allow_args:
        return "scoped_action"
    if kind in ("pipe", "tcp", "unix"):
        return "protocol_stream"
    return "machine_access"


def resource_row(entry, source, peer_by_name=None):
    cap = entry.get("capability") or {}
    tier = entry.get("trustTier") or trust_tier(entry.get("kind"), entry.get("allowArgs", False))
    require_task = bool(cap.get("requireTask"))
    row = {
        "source": source,
        "target": entry.get("target", entry["name"]),
        "name": entry["name"],
        "machine": entry.get("machine", ""),
        "summary": entry.get("summary", ""),
        "kind": entry.get("kind", ""),
        "allowArgs": bool(entry.get("allowArgs")),
        "trustTier": tier,
        "shareable": source == "local" and tier == "scoped_action" and not require_task,
        "runnable": tier == "scoped_action" and not require_task,
        "class": cap.get("class"),
        "inputs": cap.get("inputs") if isinstance(cap.get("inputs"), dict) else None,
        "effect": cap.get("effect"),
        "requireTask": require_task,
    }
    if source == "peer" and peer_by_name is not None:
        matches = peer_by_name.get(row["machine"], [])
        if len(matches) == 1:
            row["peer"] = matches[0]
    return row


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
                    require(
                        re.fullmatch("[0-9a-f]{64}", selection),
                        "Use the full verified endpoint",
                    )
                    self.peer = selection
                    require(
                        client.offers(self.peer).get("acceptsOpenRequests") is True,
                        "The recipient must allow open requests from this device first.",
                    )
                elif mode != "display":
                    self.peer, self.target = selection.split("/", 1)
                    require(
                        re.fullmatch("[0-9a-f]{64}", self.peer)
                        and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", self.target),
                        "Use full verified endpoint/capability",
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
            require(
                self.offer, "Publish an offer for this exact key and capability first"
            )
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
        if result.returncode:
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
                    if not r.get("open")
                    and r["peer"] == self.peer
                    and r.get("target") == self.target
                    and r.get("offer") == self.offer
                    and r.get("execute")
                ],
                "offers": [],
            }
        return inbox

    def _local_resources(self):
        mapping = self.loop.rpc("map", cwd=self.loop.cwd, peer="local")["targets"]
        return [
            resource_row(t, "local")
            for t in mapping
            if t.get("location") == "local"
        ]

    def _unified_resources(self, devices):
        peer_by_name = {}
        for d in devices:
            peer_by_name.setdefault(d["name"], []).append(d["endpointId"])
        mapping = self.loop.rpc("map", cwd=self.loop.cwd)["targets"]
        resources = []
        for t in mapping:
            loc = t.get("location")
            if loc == "local":
                resources.append(resource_row(t, "local"))
            elif loc == "remote":
                resources.append(resource_row(t, "peer", peer_by_name))
        cloud_status = "off"
        if self.cloud and self.cloud.configured:
            try:
                catalog = self.cloud.connections()
                cloud_status = "ready"
                for conn in catalog.get("connections", []):
                    resources.append(
                        {
                            "source": "cloud",
                            "id": conn["id"],
                            "name": conn.get("name") or conn["id"],
                            "summary": conn.get("statusLabel") or "Connected via Loop Cloud",
                            "toolCount": conn.get("toolCount"),
                            "trustTier": "cloud_connection",
                            "shareable": False,
                            "runnable": False,
                        }
                    )
            except (ValueError, OSError, KeyError, TypeError, http.client.HTTPException):
                cloud_status = "unavailable"
        elif self.options.cloud:
            cloud_status = "unconfigured"
        return resources, cloud_status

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
                    select(o, "offer", "target", "summary", "class", "inputs", "effect")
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
        resources, cloud_status = self._unified_resources(devices)
        outbox = self.loop.rpc("outbox", action={"kind": "list"}).get("items", [])
        return dict(
            mode=self.mode,
            name=self.loop.identity()["name"],
            owner=self.owner,
            **data,
            devices=devices,
            access=access["access"],
            revision=access["stateRevision"],
            resources=resources,
            outbox=outbox,
            cloud=bool(self.cloud and self.cloud.configured),
            cloudStatus=cloud_status,
        )

    def _run_capability(self, target_spec, cap, value, operation):
        if cap.get("class"):
            require(isinstance(value, dict), "Structured capability requires a JSON object")
            return self.loop.invoke(target_spec, cap["class"], value, operation)
        raw = json.dumps(value, allow_nan=False) if isinstance(value, dict) else str(value)
        return self.cli(
            "run",
            "--operation-id",
            operation,
            "--stdin",
            target_spec,
            data=raw,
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

        # Unified universal request submission, status, and cancellation
        if op in ("submit", "status", "cancel"):
            require(self.mode in ("owner", "companion", "questions"))
            guest_open = self.mode == "questions"
            guest_cap = self.mode == "companion"
            if guest_open:
                peer = self.peer
                target = None
                require(body.get("peer", self.peer) == self.peer)
                require(body.get("target") is None)
            elif guest_cap:
                peer = self.peer
                target = self.target
                require(body.get("peer", self.peer) == self.peer)
                require(body.get("target", self.target) == self.target)
            else:
                peer = body["peer"]
                target = body.get("target")
            require(re.fullmatch("[0-9a-f]{64}", peer))
            if target is not None:
                require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target))
            operation = body["id"]
            id_pat = "[a-f0-9-]{16,64}" if (guest_open or guest_cap) else "[a-zA-Z0-9.:_-]{1,128}"
            require(re.fullmatch(id_pat, operation))
            if guest_open or guest_cap:
                operation = hashlib.sha256((self.session + operation).encode()).hexdigest()
            if op == "submit":
                if target is None:
                    prefix = "[Guest using a private link]\n" if guest_open else ""
                    try:
                        prompt = prefix + text_value(body.get("input"), MAX_TEXT - len(prefix))
                    except ValueError as exc:
                        raise RequestNotSent(str(exc)) from exc
                    try:
                        accepts = self.loop.offers(peer).get("acceptsOpenRequests") is True
                    except (ValueError, OSError) as exc:
                        raise RequestNotSent(
                            "Unable to reach the recipient. Your request has not been sent."
                        ) from exc
                    if not accepts:
                        raise RequestNotSent(
                            "This peer is not accepting open requests from you yet."
                        )
                    report = self.loop.submit(peer, operation, value=prompt)
                else:
                    offer = body.get("offer")
                    require(isinstance(offer, str) and offer, "Missing capability offer")
                    if guest_cap:
                        require(offer == self.offer, "This link is for a different offer")
                        require("input" in body and body["input"] is not None, "Input required")
                    val = body.get("input")
                    if val is not None:
                        val = payload_value(val, structured=isinstance(val, dict))
                    report = self.loop.submit(
                        peer, operation, target=target, offer=offer, value=val
                    )
            elif op == "cancel":
                report = self.loop.cancel(peer, operation, target=target)
            else:
                report = self.loop.status(peer, operation, target=target)
            if guest_open:
                return select(
                    report, "status", "created", "decisionDeadline", "result", "fulfillmentMode"
                )
            return report

        # Owner & restricted review decisions
        if op in ("review", "decline", "fulfill"):
            ticket = body["ticket"]
            require(self.mode in ("review", "owner"))
            if self.mode == "review":
                require(
                    any(r["ticket"] == ticket for r in self.requests()["requests"])
                )
                if op == "fulfill":
                    f = body.get("fulfillment") or {}
                    require(
                        f.get("mode") == "approve_target" and f.get("limit") is None,
                        "Review links can run once or decline only",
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
                    f"Request status changed to {review['status']}. Refresh Requests."
                )
            with self.lock:
                require(ticket in self.seen, "Review this request first")
                self.seen.remove(ticket)
            if op == "decline":
                return self.loop.decline(ticket)
            f = body.get("fulfillment")
            require(isinstance(f, dict) and isinstance(f.get("mode"), str))
            mode = f["mode"]
            if mode == "text":
                require(review.get("open") is True)
                answer = text_value(f.get("text"), MAX_RESULT)
                source = f.get("source")
                if source is not None:
                    require(isinstance(source, str) and 0 < len(source) <= 128)
                return self.loop.fulfill_text(ticket, answer, source=source)
            if mode == "run_capability":
                require(review.get("open") is True)
                target = f["target"]
                require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target))
                cap = next(
                    (r for r in self._local_resources() if r["name"] == target and r["shareable"]),
                    None,
                )
                require(cap is not None, "Select a local scoped capability")
                val = payload_value(f.get("input"), structured=bool(cap.get("class")))
                uses = seconds = None
                if f.get("limit") is not None:
                    lim = f["limit"]
                    uses = number(lim["uses"], 100)
                    seconds = number(lim["seconds"], 86400)
                return self.loop.fulfill_capability(
                    ticket,
                    target,
                    val,
                    also_offer=bool(f.get("alsoOffer")),
                    uses=uses,
                    seconds=seconds,
                )
            if mode == "share_capability":
                require(review.get("open") is True)
                target = f["target"]
                require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target))
                require(
                    body.get("revision") == self.loop.access()["stateRevision"],
                    "Access changed. Refresh and review again.",
                )
                cap = next(
                    (r for r in self._local_resources() if r["name"] == target and r["shareable"]),
                    None,
                )
                require(cap is not None, "Select a local scoped capability")
                uses = seconds = None
                if f.get("limit") is not None:
                    lim = f["limit"]
                    uses = number(lim["uses"], 100)
                    seconds = number(lim["seconds"], 86400)
                note = f.get("note")
                if note is not None and str(note).strip():
                    note = text_value(note, MAX_TEXT)
                else:
                    note = None
                return self.loop.fulfill_share(
                    ticket, target, uses=uses, seconds=seconds, note=note
                )
            if mode == "approve_target":
                require(not review.get("open"))
                lim = f.get("limit")
                if lim is None:
                    return self.loop.run_once(ticket)
                return self.loop.approve(
                    ticket,
                    uses=number(lim["uses"], 100),
                    seconds=number(lim["seconds"], 86400),
                )
            raise ValueError("Unknown fulfillment mode")

        # Owner-only operations below
        require(self.mode == "owner")
        if op == "allow-open":
            peer = body["peer"]
            require(re.fullmatch("[0-9a-f]{64}", peer))
            require(type(body["enabled"]) is bool)
            return self.loop.allow_open(peer, body["enabled"])

        if op == "queue":
            peer = body["peer"]
            require(re.fullmatch("[0-9a-f]{64}", peer))
            req_id = body["id"]
            require(re.fullmatch("[a-f0-9]{32}", req_id))
            target = body.get("target")
            offer = body.get("offer")
            action = dict(kind="queue", cwd=self.loop.cwd, peer=peer, id=req_id)
            if target is None:
                action["input"] = text_value(body.get("input"), MAX_TEXT)
            else:
                require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target))
                require(isinstance(offer, str) and offer)
                action["target"] = target
                action["offer"] = offer
                if body.get("input") is not None:
                    action["input"] = payload_value(
                        body["input"], structured=isinstance(body["input"], dict)
                    )
            return self.loop.rpc("outbox", action=action)

        if op == "stop-queue":
            require(re.fullmatch("[a-zA-Z0-9.:_-]{1,128}", body["id"]))
            return self.loop.rpc("outbox", action={"kind": "stop", "id": body["id"]})

        if op == "run":
            target = body["target"]
            require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", target))
            operation = body["id"]
            require(re.fullmatch("[a-f0-9-]{16,64}", operation))
            peer = body.get("peer")
            if peer is None:
                cap = next(
                    (r for r in self._local_resources() if r["name"] == target and r["runnable"]),
                    None,
                )
                require(cap is not None, "Capability is not runnable here")
                val = payload_value(body.get("input", ""), structured=bool(cap.get("class")))
                return self._run_capability(f"local/{target}", cap, val, operation)
            require(re.fullmatch("[0-9a-f]{64}", peer))
            mapping = self.loop.rpc("map", cwd=self.loop.cwd, peer=peer)["targets"]
            cap = next(
                (
                    resource_row(t, "peer")
                    for t in mapping
                    if t.get("location") == "remote" and t["name"] == target
                ),
                None,
            )
            require(cap is not None and cap["runnable"], "Capability is not runnable here")
            val = payload_value(body.get("input", ""), structured=bool(cap.get("class")))
            return self._run_capability(f"{peer}/{target}", cap, val, operation)

        if op.startswith("cloud-"):
            require(
                self.cloud is not None and self.cloud.configured,
                "Configure LOOP_HUB_URL and a Hub token, then start with --cloud.",
            )
            if op == "cloud-tools":
                return self.cloud.tools(body["connection"])
            if op == "cloud-inspect":
                return self.cloud.inspect(body["connection"], body["tool"])
            if op == "cloud-preview":
                return self.cloud.preview(
                    body["connection"], body["tool"], body["arguments"]
                )
            if op == "cloud-run":
                return self.cloud.run(body["token"])
            raise ValueError("Unknown Cloud operation")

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
                    "Review this capability first",
                )
                _, manifest, stat = self.preview
                self.preview = None
            require(
                Path(manifest["program"]).stat() == stat,
                "Executable changed. Review again.",
            )
            return self.loop.add_private(manifest, check=False)

        if op == "invite":
            return self.loop.invitation()

        if op == "join":
            ticket = body["invitation"].strip()
            require(
                ticket.startswith(("loop1_", "loopconnect://join/"))
                and len(ticket) < 8192,
                "Use a private pairing invitation",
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
            mapping = self.loop.rpc("map", cwd=self.loop.cwd, peer=peer)["targets"]
            result["granted"] = [
                resource_row(t, "peer")
                for t in mapping
                if t.get("location") == "remote"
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
            require(
                any(
                    r["name"] == target and r["shareable"]
                    for r in self._local_resources()
                ),
                "Bounded sharing supports scoped actions only",
            )
            device_id = next(
                d["deviceId"]
                for d in self.loop.devices()
                if d["endpointId"] == peer
            )
            require(
                not any(
                    target in p["grants"]
                    for p in access["access"]
                    if p["deviceId"] == device_id
                ),
                "An existing share must be managed in Shares",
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
            require(0 < length <= 65536 and not self.headers.get("Transfer-Encoding"))
            data = json.loads(self.rfile.read(length))
            result = server.console.handle(data)
            self.reply(200, json.dumps(result))
        except RequestNotSent as exc:
            self.reply(400, json.dumps(dict(code="request_not_sent", error=str(exc))))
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
