#!/usr/bin/env python3
"""Compose two independently authorized inventories without sharing either with the other."""

import argparse
import os
import json
import subprocess
import sys
import time


def read_command(*args):
    result = subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        timeout=12,
        check=True,
    )
    return json.loads(result.stdout)


def items(data, key, fields):
    rows = data[key]
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(key)
    return [
        {k: row[k] for k in fields if type(row.get(k)) in (str, bool, int)}
        for row in rows
    ]


def core(directory):
    data = read_command(
        os.environ.get("LOOP_WORKFLOW_BIN", "loop"),
        *(["--dir", directory] if directory else []),
        "--json",
        "map",
    )
    if data.get("ok") is not True:
        raise ValueError("Core map failed")
    return {
        "status": "available",
        "scoped": data.get("scope") is not None,
        "machines": items(
            data, "machines", ("name", "loopSide", "online", "availability")
        ),
        "targets": items(data, "targets", ("target", "kind")),
    }


def cloud(data):
    if isinstance(data.get("text"), str):
        data = json.loads(data["text"])
    rows = items(data, "connections", ("id", "name", "statusLabel", "toolCount"))
    total = data.get("total", data.get("summary", {}).get("total"))
    return {
        "status": "partial"
        if type(total) is int and total > len(rows)
        else "available",
        "connections": rows,
        "total": total if type(total) is int else None,
    }


def cloud_cli():
    def page(offset):
        query = json.dumps({"type": "connections", "limit": 50, "offset": offset})
        return cloud(
            read_command("loop-cloud", "call", "loop__search", "--json", query)
        )

    deadline = time.monotonic() + 20
    result = page(0)
    rows = result["connections"]
    seen = {row.get("id") for row in rows}
    while result["status"] == "partial" and rows and time.monotonic() < deadline:
        more = collect(lambda: page(len(rows)))
        batch = more.get("connections", [])
        ids = {row.get("id") for row in batch}
        if (
            not batch
            or seen & ids
            or len(ids) != len(batch)
            or more["total"] != result["total"]
        ):
            break
        seen.update(ids)
        rows.extend(batch)
        if len(rows) >= result["total"]:
            result["status"] = "available"
    return result


def collect(fn):
    try:
        return fn()
    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        subprocess.SubprocessError,
    ):
        # Raw diagnostics may contain credentials or remote-supplied text.
        return {"status": "unavailable"}


def catalog(report):
    """Combine display metadata only. Labels never select an execution authority."""
    rows = []
    for source, key, kind in (
        ("loop-core", "targets", "action"),
        ("loop-cloud", "connections", "connection"),
    ):
        for item in report[source].get(key, []):
            label = item.get("target") or item.get("name") or item.get("id")
            if isinstance(label, str):
                rows.append(
                    {"source": source, "type": kind, "label": label, "details": item}
                )
    return sorted(rows, key=lambda row: (row["label"].casefold(), row["source"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", help="Loop Core identity directory")
    options = parser.add_mutually_exclusive_group()
    options.add_argument(
        "--cloud", action="store_true", help="also query the configured loop-cloud CLI"
    )
    options.add_argument(
        "--cloud-stdin",
        action="store_true",
        help="read Cloud connections JSON from stdin",
    )
    args = parser.parse_args()
    report = {
        "loop-core": collect(lambda: core(args.dir)),
        "loop-cloud": {"status": "not requested"},
    }
    if args.cloud:
        report["loop-cloud"] = collect(cloud_cli)
    elif args.cloud_stdin:
        report["loop-cloud"] = collect(lambda: cloud(json.load(sys.stdin)))
    print(json.dumps(dict(report, inventory=catalog(report)), indent=2))
    return int(any(v["status"] in {"partial", "unavailable"} for v in report.values()))


if __name__ == "__main__":
    sys.exit(main())
