"""Independent Loop/1 local client. Uses only the Python standard library."""

import base64
import hashlib
import json
import os
import socket
from pathlib import Path

FRAME = 1048576
PAGE = 524288
LIMIT = 67108864


def frame(stream):
    line = stream.readline(FRAME + 2)
    if not line.endswith(b"\n") or len(line) > FRAME + 1:
        raise ValueError("Oversized or incomplete Loop reply")
    return json.loads(line.decode("utf-8"))


def snapshot(stream, first):
    digest = first["mapRevision"]
    page = first
    raw = bytearray()
    for index in range(LIMIT // PAGE):
        if (
            set(page) != {"mapRevision", "index", "last", "bytes"}
            or page["mapRevision"] != digest
            or type(page["index"]) is not int
            or page["index"] != index
            or type(page["last"]) is not bool
        ):
            raise ValueError("Mixed map pages")
        chunk = base64.b64decode(page["bytes"], validate=True)
        if not 0 < len(chunk) <= PAGE or (not page["last"] and len(chunk) != PAGE):
            raise ValueError("Invalid page size")
        raw.extend(chunk)
        if page["last"]:
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("Invalid map digest")
            return json.loads(raw.decode("utf-8"))
        if len(raw) < LIMIT:
            page = frame(stream)
    raise ValueError("Map exceeds limit")


class Loop:
    def __init__(self, path, cwd=None):
        self.path = os.fspath(path)
        self.cwd = str(Path(cwd or ".").resolve())

    def rpc(self, cmd, **fields):
        message = json.dumps(
            dict(cmd=cmd, **fields),
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode()
        if len(message) > FRAME:
            raise ValueError("Request too large")
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(45)
            conn.connect(self.path)
            conn.sendall(message + b"\n")
            with conn.makefile("rb") as stream:
                reply = frame(stream)
                if cmd == "map" and "mapRevision" in reply:
                    reply = snapshot(stream, reply)
        if reply.get("ok") is not True:
            raise ValueError(reply.get("error", "Loop request failed"))
        data = reply["data"]
        if data["replyType"] == {"grant": "allow"}.get(cmd, cmd) and cmd in {
            "map",
            "status",
            "peers",
            "invite",
            "grant",
        }:
            return data
        if data["replyType"] != "report":
            raise ValueError("Unexpected Loop response")
        return data["report"]

    def profile(self):
        result = self.rpc("profile")
        if result["profile"] != "loop/1":
            raise ValueError("Incompatible profile")
        return result

    def discover(self, query=None):
        return self.rpc("map", cwd=self.cwd, query=query)

    def invoke(self, target, contract, value, operation_id):
        report = self.rpc(
            "invoke",
            request={
                "profile": "loop/1",
                "operationId": operation_id,
                "cwd": self.cwd,
                "class": contract,
                "target": target,
                "input": value,
            },
        )
        receipt = report["receipt"]
        if (
            report.get("profile") != "loop/1"
            or receipt.get("operationId") != operation_id
            or receipt.get("class") != contract
            or receipt.get("target") != target
        ):
            raise ValueError("Mismatched invocation receipt")
        return report

    def receipt(self, operation_id, provider=False):
        key = "inspect_provider" if provider else "inspect"
        return self.rpc("control", action={key: {"id": operation_id, "scope": ""}})

    def remote(self, peer, kind, **fields):
        return self.rpc(
            "requests",
            action=dict(
                kind="remote", peer=peer, cwd=self.cwd, query=dict(kind=kind, **fields)
            ),
        )

    def offers(self, peer):
        return self.remote(peer, "list")

    def ask_person(self, peer, operation_id, text):
        """Send one question to an opted-in peer. A question never runs a tool."""
        return self.remote(peer, "ask_person", id=operation_id, text=text)

    def person_status(self, peer, operation_id):
        return self.remote(peer, "person_status", id=operation_id)

    def cancel_person(self, peer, operation_id):
        return self.remote(peer, "cancel_person", id=operation_id)

    def ask(self, peer, target, offer, operation_id, *, text=None):
        """Omit text for future access. Even an empty string requests execution."""
        return self.remote(
            peer, "ask", target=target, offer=offer, id=operation_id, input=text
        )

    def status(self, peer, target, operation_id):
        return self.remote(peer, "status", target=target, id=operation_id)

    def cancel(self, peer, target, operation_id):
        return self.remote(peer, "cancel", target=target, id=operation_id)


class Owner(Loop):
    """For a trusted local UI. The underlying socket itself carries owner authority."""

    def identity(self):
        return self.rpc("status")

    def devices(self):
        return self.rpc("peers")["peers"]

    def access(self):
        return self.rpc("control", action="access")

    def add_private(self, manifest, *, check=True):
        if manifest.get("shareMode") != "manual" or manifest.get("allowedSubcommands"):
            raise ValueError("Use a manual fixed action")
        return self.rpc(
            "control", action={"add": {"manifest": manifest, "check": check}}
        )

    def invitation(self):
        return self.rpc("invite", ttl_hours=1, max_uses=1, auto_allow=False)

    def grant(self, peer, target, uses, seconds, revision):
        if not 0 < uses <= 100 or not 0 < seconds <= 86400 or type(revision) is not int:
            raise ValueError("Provide a current revision and bounded grant")
        if "bounded-grants" not in self.identity().get("build", {}).get("features", []):
            raise ValueError("Upgrade the local daemon before sharing")
        return self.rpc(
            "grant",
            peer=peer,
            only=[target],
            keep=True,
            all=False,
            ttl_secs=seconds,
            max_uses=uses,
            reviewed_epoch=revision,
            approval_required=False,
            delegatable=False,
        )

    def publish(self, peer, target):
        return self.rpc(
            "requests", action=dict(kind="publish", peer=peer, target=target)
        )

    def hide(self, peer, target):
        return self.rpc("requests", action=dict(kind="hide", peer=peer, target=target))

    def inbox(self):
        return self.rpc("requests", action=dict(kind="inbox"))

    def receive(self, peer, enabled):
        """Choose whether this specific paired peer may send questions."""
        if type(enabled) is not bool:
            raise ValueError("Choose whether to receive questions")
        return self.rpc(
            "requests", action=dict(kind="receive", peer=peer, enabled=enabled)
        )

    def reply(self, ticket, text):
        """Send a manual response to a pending question without granting access."""
        return self.rpc("requests", action=dict(kind="reply", ticket=ticket, text=text))

    def follow_up(self, ticket, target):
        """Offer a reviewed action to the original sender without executing it."""
        return self.rpc(
            "requests", action=dict(kind="follow_up", ticket=ticket, target=target)
        )

    def review(self, ticket):
        return self.rpc("requests", action=dict(kind="review", ticket=ticket))

    def decline(self, ticket):
        return self.rpc("requests", action=dict(kind="decline", ticket=ticket))

    def run_once(self, ticket):
        return self.rpc(
            "requests", action=dict(kind="decide", ticket=ticket, limit=None)
        )

    def approve(self, ticket, *, uses, seconds):
        return self.rpc(
            "requests",
            action=dict(
                kind="decide", ticket=ticket, limit=dict(uses=uses, seconds=seconds)
            ),
        )

    def manage(self, peer, target, change, *, remaining=None):
        if change == "reduce":
            change = {"reduce": remaining}
        elif change not in ("pause", "resume", "revoke"):
            raise ValueError("Unknown share operation")
        return self.rpc(
            "requests",
            action=dict(kind="manage", peer=peer, target=target, change=change),
        )
