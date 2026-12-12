"""Verify strict fixed commands using disposable files on a supported OS."""
from contextlib import ExitStack
from pathlib import Path
import runpy
import subprocess
import sys
import time

Pair = runpy.run_path(str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py"))["Pair"]


def install(pair, name, executable, arg="", source="", size=256, count=1):
    lines = ["6", executable, name, "Private fixture"]
    if arg:
        lines.append(str(arg))
    lines.append("")
    if source:
        lines.append(str(source))
    lines.extend(["", "10", str(size), str(count), "install", ""])
    result = subprocess.run(
        [pair.binary, "--dir", str(pair.root / "studio"), "add", "--guided"],
        input="\n".join(lines), cwd=pair.root, env=pair.env, capture_output=True,
        timeout=10, text=True,
    )
    if result.returncode:
        raise RuntimeError(result.stderr[-420:])


with ExitStack() as stack:
    pair = Pair(stack, Path(sys.argv[1]).resolve())
    pair.pair("fixture")
    sample = pair.root / "test.txt"
    sample.write_text("abcdefghijk")
    install(pair, "read-one", "/bin/cat", sample, sample, size=5)
    install(pair, "blocked", "/bin/cat", sample)
    assert "read-one" not in str(pair.cli("alex", "map"))
    result = pair.cli("studio","run","local/read-one")
    assert "abcde" in str(result) and "abcdef" not in str(result), result
    pair.cli("studio","run","local/blocked",deny=True)
    print("PASS isolated preview, private default, read selection and output limit")
    install(pair, "slow", "/bin/sleep", "2")
    call = pair.command("studio", "run", "local/slow")
    with subprocess.Popen(call, env=pair.env, cwd=pair.root, stdout=subprocess.PIPE) as child:
        time.sleep(0.45)
        assert child.poll() is None
        refused = pair.cli("studio", "run", "local/slow", deny=True)
        assert "concurrency limit" in str(refused), refused
        assert child.wait(5) == 0
    pair.cli("studio", "run", "local/slow")
    print("PASS simultaneous call refused and slot released on completion")
