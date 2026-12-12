"""Independent Loop/1 CLI using the standard-library client SDK."""

import argparse
import json
import runpy
import sys
from pathlib import Path

Loop = runpy.run_path(
    str(Path(__file__).resolve().parents[2] / "sdk/python/loop_client.py")
)["Loop"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--cwd", type=Path)
    cmd = parser.add_subparsers(dest="cmd", required=True)
    cmd.add_parser("profile")
    cmd.add_parser("map").add_argument("query", nargs="?")
    run = cmd.add_parser("invoke")
    run.add_argument("target")
    run.add_argument("contract")
    run.add_argument("--operation-id", required=True)
    inspect = cmd.add_parser("receipt")
    inspect.add_argument("id")
    inspect.add_argument("--provider", action="store_true")
    args = parser.parse_args()
    client = Loop(args.socket, args.cwd)
    try:
        result = client.profile()
        if args.cmd == "map":
            result = client.discover(args.query)
        elif args.cmd == "receipt":
            result = client.receipt(args.id, args.provider)
        elif args.cmd == "invoke":
            data = sys.stdin.buffer.read(32769)
            if len(data) > 32768:
                raise ValueError("Input too large")
            result = client.invoke(
                args.target, args.contract, json.loads(data), args.operation_id
            )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return int(args.cmd == "invoke" and result["receipt"]["status"] != "succeeded")
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(error, file=sys.stderr)
        if args.cmd == "invoke":
            print(
                "Inspect receipt",
                args.operation_id,
                "before retrying.",
                file=sys.stderr,
            )
        return 1


if __name__ == "__main__":
    sys.exit(main())
