"""Inspect fixed loopback listeners without following redirects or returning bodies."""

import http.client
import json
import socket
import sys


def probe(args):
    if len(args) == 2 and args[0] == "nats":
        with socket.create_connection(("127.0.0.1", int(args[1])), 3) as conn:
            with conn.makefile("rb") as reader:
                ready = reader.read(5) == b"INFO "
        return {"natsGreeting": ready}, ready

    if len(args) != 3 or args[0] not in {"http", "couchdb"}:
        raise SystemExit("Invalid probe")
    conn = http.client.HTTPConnection("127.0.0.1", int(args[1]), timeout=3)
    try:
        conn.request("GET", args[2])
        code = conn.getresponse().status
    finally:
        conn.close()
    if args[0] == "couchdb" and code == 401:
        return {"http": code, "state": "reachable, authentication required"}, True
    return {"http": code}, 200 <= code < 300


if __name__ == "__main__":
    try:
        result, ok = probe(sys.argv[1:])
        print(json.dumps(result))
        sys.exit(0 if ok else 1)
    except (OSError, ValueError, http.client.HTTPException):
        sys.exit("Service unavailable or invalid response")
