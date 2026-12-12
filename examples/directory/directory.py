"""Local opt-in directory. Each remote call addresses one verified endpoint."""

import argparse
import json
from pathlib import Path
import re
import runpy
import sys

CORE = Path(__file__).resolve().parents[2]
Loop = runpy.run_path(str(CORE / "sdk/python/loop_client.py"))["Loop"]


def directory(path):
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("Expected a list of contacts")
    known = {}
    for entry in records:
        if not isinstance(entry, dict) or set(entry) != {"name", "kind", "endpoint"}:
            raise ValueError("Expected name, kind and endpoint")
        key = entry["endpoint"]
        if (
            not all(isinstance(v, str) for v in entry.values())
            or not re.fullmatch("[0-9a-f]{64}", key)
            or key in known
            or entry["kind"] not in ("person", "team", "business")
            or not entry["name"].isprintable()
            or not 1 <= len(entry["name"].strip()) <= 100
        ):
            raise ValueError("Invalid contact or duplicate endpoint")
        known[key] = entry
    return known


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    ops = parser.add_subparsers(dest="op", required=True)
    ops.add_parser("list", help="List local labels only")
    for op in ("show", "ask", "status", "cancel"):
        cmd = ops.add_parser(op)
        cmd.add_argument("endpoint", help="Verified full endpoint ID")
        if op != "show":
            cmd.add_argument("id", help="Saved operation ID")
    args = parser.parse_args()
    entries = directory(args.directory)
    if args.op == "list":
        return list(entries.values())
    key = args.endpoint
    if key not in entries:
        raise ValueError("Choose a verified endpoint from the directory")
    client = Loop(args.socket)
    if args.op in ("show", "ask"):
        report = client.offers(key)
        if report.get("provider") != key:
            raise ValueError("The selected endpoint changed")
        accepts = report.get("acceptsRequests") is True
        if args.op == "show":
            return {
                "contact": entries[key],
                "acceptsRequests": accepts,
                "offers": [
                    {"target": item["target"], "offer": item["offer"]}
                    for item in report["offers"]
                ],
            }
        if not accepts:
            raise ValueError("This contact is not accepting questions")
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            raise ValueError("Question exceeds 4096 UTF-8 bytes")
        return client.ask_person(key, args.id, raw.decode("utf-8"))
    if args.op == "cancel":
        return client.cancel_person(key, args.id)
    return client.person_status(key, args.id)


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except (ValueError, OSError, KeyError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        sys.exit(1)
