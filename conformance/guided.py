"""Check guided setup and installed policy integrity using disposable identities."""

from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import subprocess
import sys

Pair = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py")
)["Pair"]


def setup(pair, answers):
    return subprocess.run(
        [pair.binary, "--dir", str(pair.root / "studio"), "add", "--guided"],
        input=answers,
        env=pair.env,
        cwd=pair.root,
        text=True,
        timeout=12,
        capture_output=True,
        check=True,
    ).stdout


with ExitStack() as stack:
    pair = Pair(stack, Path(sys.argv[1]).resolve())
    pair.pair("fixture")
    answers = "1\n/bin/echo\nmy-tool\nReturn greeting\nhello\n\n"
    assert "Cancelled" in setup(pair, answers + "cancel\n")
    pair.cli("studio", "run", "local/my-tool", deny=True)
    assert "Connected" in setup(pair, answers + "connect\n")
    assert "hello" in str(pair.cli("studio", "run", "local/my-tool"))
    assert "my-tool" not in str(pair.cli("alex", "map"))
    print("PASS cancelled preview, private command and local run")

    source = pair.root / "sample"
    source.mkdir()
    manifest = {
        "schemaVersion": 1, "name": "sample", "version": "1",
        "targets": [{
            "kind": "cmd", "name": "check", "program": "/bin/echo",
            "description": "Synthetic", "noArgs": True, "fixedArgs": ["ok"],
        }],
        "files": ["authority.json"],
    }
    (source / "loop.json").write_text(json.dumps(manifest))
    (source / "authority.json").write_text('{"isolation":"process"}')
    setup(pair, f"2\n{source}\ninstall\n")
    pair.cli("studio", "run", "local/check")
    policy, = (pair.root / "studio/extensions").glob("*/authority.json")
    policy.write_text("{}")
    pair.cli("studio", "run", "local/check", deny=True)
    policy.unlink()
    pair.cli("studio", "run", "local/check", deny=True)
    print("PASS changed and missing package policy blocked")
