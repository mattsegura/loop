"""Optional owner-only calls to the Loop Hub API used by loop-cloud."""
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import threading
import time
from urllib.parse import urlsplit


class Cloud:
    def __init__(self):
        self._lock = threading.Lock()
        self._pending = None
        self._url = urlsplit(os.environ.get("LOOP_HUB_URL", ""))
        self._token = os.environ.get("LOOP_HUB_TOKEN") or os.environ.get("LOOP_TOKEN")

    def _call(self, method, args):
        u = self._url
        if not (u.hostname and u.path in ("", "/") and not u.query and not u.fragment
                and u.username is None and u.password is None and self._token):
            raise ValueError("Set LOOP_HUB_URL and a Hub token on the owner host first.")
        if u.scheme == "https":
            transport = http.client.HTTPSConnection
        elif u.scheme == "http" and u.hostname == "127.0.0.1":
            transport = http.client.HTTPConnection
        else:
            raise ValueError("A remote Hub requires HTTPS.")
        conn = transport(u.hostname, u.port, timeout=20)
        try:
            conn.request("POST", "/api/v1/tools/" + method + "/call",
                         json.dumps({"arguments": args}, allow_nan=False),
                         {"Content-Type": "application/json", "Authorization": "Bearer " + self._token})
            response = conn.getresponse()
            raw = response.read(1048577)
            if response.status != 200 or len(raw) > 1048576:
                raise ValueError("Cloud call unavailable. Check permissions and activity.")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise ValueError("Unexpected Cloud response.")
            if method != "loop__run" and result.get("isError"):
                raise ValueError("Cloud denied discovery. Check the signed-in account.")
            if method != "loop__run" and isinstance(result.get("text"), str):
                return json.loads(result["text"])
            return result
        finally:
            conn.close()

    @property
    def configured(self):
        return bool(self._token and self._url.hostname)

    def connections(self):
        rows = []
        seen = set()
        total = None
        for _ in range(50):
            data = self._call("loop__search", dict(type="connections", limit=50, offset=len(rows)))
            batch = data["connections"]
            count = data.get("total", data.get("summary", {}).get("total"))
            if total is not None and total != count:
                raise ValueError("Inventory changed. Refresh to continue.")
            total = count
            for row in batch:
                key = row["id"]
                if key in seen:
                    raise ValueError("Duplicate connection. Refresh the inventory.")
                seen.add(key)
                rows.append({k: row[k] for k in ("id", "name", "statusLabel", "toolCount") if k in row})
            if not batch or total is None or len(rows) >= total:
                break
        return dict(connections=rows, total=total)

    def tools(self, connection):
        if not (isinstance(connection, str) and "__" not in connection
                and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", connection)):
            raise ValueError("Choose an exact Cloud connection.")
        info = self._call("loop__inspect", {"type": "connection", "id": connection})
        if info.get("id") != connection or info.get("enabled") is not True or info.get("connected") is not True:
            raise ValueError("Connection disabled or offline.")
        prefix = connection + "__"
        names = [name for name in info["tools"] if isinstance(name, str) and name.startswith(prefix)
                 and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name[len(prefix):])]
        if connection == "loop" or len(names) != len(set(names)):
            raise ValueError("Select an unambiguous application connection.")
        identity = {k: info.get(k) for k in ("id", "url", "command", "transport", "account", "accountId")}
        return dict(connection=connection, tools=names, hub=self._url.netloc,
                    revision=hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest())

    def inspect(self, connection, tool, arguments=None):
        route = self.tools(connection)
        if tool not in route["tools"]:
            raise ValueError("The selected tool is no longer available.")
        query = {"type": "tool", "id": tool}
        if arguments is not None:
            query["arguments"] = arguments
        info = self._call("loop__inspect", query)
        if (info.get("tool") != tool or not isinstance(info.get("inputSchema"), dict)
                or (info.get("approvalPolicy") or {}).get("decision") in ("deny", "blocked")):
            raise ValueError("Tool unavailable or blocked by Cloud policy.")
        route.pop("tools")
        route.update({k: info.get(k) for k in ("tool", "description", "inputSchema", "annotations")})
        return route

    def preview(self, connection, tool, arguments):
        raw = json.dumps(arguments, sort_keys=True, allow_nan=False)
        if not isinstance(arguments, dict) or len(raw) > 16384 or "{{" in raw:
            raise ValueError("Use a small JSON object without Vault placeholders.")
        plan = self.inspect(connection, tool, arguments)
        token = secrets.token_hex(24)
        with self._lock:
            self._pending = (token, time.monotonic() + 120, json.dumps(plan, sort_keys=True), raw)
        return dict(token=token, plan=plan, arguments=json.loads(raw))

    def run(self, token):
        with self._lock:
            if not self._pending or not hmac.compare_digest(token, self._pending[0]):
                raise ValueError("Preview this Cloud action again.")
            _, deadline, saved, raw = self._pending
            self._pending = None
        plan, arguments = json.loads(saved), json.loads(raw)
        if time.monotonic() >= deadline or self.inspect(plan["connection"], plan["tool"], arguments) != plan:
            raise ValueError("Cloud preview expired or changed. Review the action again.")
        try:
            return self._call("loop__run", dict(tool=plan["tool"], arguments=arguments))
        except Exception:
            raise ValueError("Outcome unknown. Check Cloud activity before retrying.") from None
