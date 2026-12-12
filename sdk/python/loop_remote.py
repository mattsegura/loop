"""Restricted Loop client. Requires only Python's standard library and a private link."""

import http.client
import ipaddress
import json
import re
import ssl
from urllib.parse import urlsplit


class Remote:
    """The server pins the role, peer and action. Do not persist or log the URL."""

    def __init__(self, link, *, trusted_ca=None):
        url = urlsplit(link)
        if (
            url.username
            or url.password
            or url.path != "/"
            or url.query
            or not url.port
            or not re.fullmatch("[A-Za-z0-9_-]{43}", url.fragment)
        ):
            raise ValueError("Invalid Loop link")
        self.host = str(ipaddress.IPv4Address(url.hostname))
        self.port = url.port
        self.origin = f"{url.scheme}://{self.host}:{self.port}"
        self._token = url.fragment
        if url.scheme == "https":
            self.context = ssl.create_default_context(cafile=trusted_ca)
        elif url.scheme == "http" and ipaddress.ip_address(self.host).is_loopback:
            self.context = None
        else:
            raise ValueError("HTTPS required outside loopback")
        if self.snapshot().get("mode") not in (
            "review",
            "companion",
            "display",
            "questions",
        ):
            raise ValueError("Use a restricted link")

    def _call(self, op, **params):
        if self.context:
            conn = http.client.HTTPSConnection(
                self.host, self.port, context=self.context, timeout=20
            )
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=20)
        try:
            conn.request(
                "POST",
                "/api",
                body=json.dumps(dict(op=op, **params)),
                headers={
                    "Authorization": "Bearer " + self._token,
                    "Origin": self.origin,
                    "Content-Type": "application/json",
                },
            )
            response = conn.getresponse()
            raw = response.read(1048577)
            if len(raw) > 1048576 or response.status not in (200, 400):
                raise ValueError("Link expired, unavailable or invalid")
            report = json.loads(raw)
            if response.status != 200:
                raise ValueError(report.get("error", "Rejected"))
            return report
        finally:
            conn.close()

    def snapshot(self):
        return self._call("snapshot")

    def ask_person(self, operation_id, text):
        """Use a fresh UUID hex string. Check the result through this same link."""
        return self._call("ask-person", id=operation_id, text=text)

    def person_status(self, operation_id):
        return self._call("person-status", id=operation_id)

    def cancel_person(self, operation_id):
        return self._call("cancel-person", id=operation_id)

    def ask(self, offer, operation_id, text):
        """Use a unique UUID hex string and save it before calling."""
        return self._call("ask", offer=offer, id=operation_id, input=text)

    def status(self, operation_id):
        return self._call("status", id=operation_id)

    def cancel(self, operation_id):
        return self._call("cancel", id=operation_id)

    def review(self, ticket):
        return self._call("review", ticket=ticket)

    def decline(self, ticket):
        return self._call("decline", ticket=ticket)

    def run_once(self, ticket):
        return self._call("once", ticket=ticket)
