"""Run an offline macOS inference check with a generated single-layer GGUF fixture.

Use python3 -I -B extensions/model/smoke.py from the checkout after cargo build.
No model downloads, accounts or existing device profiles are involved.
"""

from contextlib import ExitStack
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/loop").resolve()


def write_fixture(path):
    # GGUF v3. Zero attention and feed-forward matrices preserve the input
    # embedding. The output projection maps any input except Z to Z, then EOS.
    def pack(fmt, *xs):
        return struct.pack("<" + fmt, *xs)

    def string(s):
        b = s.encode()
        return pack("Q", len(b)) + b

    def entry(kind, x):
        if kind == 8:
            return string(x)
        if kind == 9:
            element, values = x
            return pack("IQ", element, len(values)) + b"".join(
                entry(element, v) for v in values
            )
        return pack({4: "I", 5: "i", 6: "f"}[kind], x)

    tokens = (
        ["<unk>", "<s>", "</s>"] + ["<0x%02X>" % i for i in range(256)] + ["▁", "Z"]
    )
    meta = {
        "general.architecture": (8, "llama"),
        "general.name": (8, "loop-fixture"),
        "llama.context_length": (4, 8192),
        "llama.embedding_length": (4, 32),
        "llama.block_count": (4, 1),
        "llama.feed_forward_length": (4, 64),
        "llama.attention.head_count": (4, 1),
        "llama.attention.head_count_kv": (4, 1),
        "llama.rope.dimension_count": (4, 32),
        "llama.attention.layer_norm_rms_epsilon": (6, 0.00001),
        "tokenizer.ggml.model": (8, "llama"),
        "tokenizer.ggml.tokens": (9, (8, tokens)),
        "tokenizer.ggml.scores": (9, (6, [0.0] * len(tokens))),
        "tokenizer.ggml.token_type": (9, (5, [2, 3, 3] + [6] * 256 + [1, 1])),
        "tokenizer.ggml.bos_token_id": (4, 1),
        "tokenizer.ggml.eos_token_id": (4, 2),
        "tokenizer.ggml.unknown_token_id": (4, 0),
    }
    shapes = {
        "token_embd": (32, len(tokens)),
        "output_norm": (32,),
        "output": (32, len(tokens)),
        "blk.0.attn_norm": (32,),
        "blk.0.ffn_norm": (32,),
        "blk.0.ffn_gate": (32, 64),
        "blk.0.ffn_up": (32, 64),
        "blk.0.ffn_down": (64, 32),
    }
    for k in ["q", "k", "v", "output"]:
        shapes["blk.0.attn_" + k] = (32, 32)
    buf = b"GGUF" + pack("IQQ", 3, len(shapes), len(meta))
    for key, (kind, val) in meta.items():
        buf += string(key) + pack("I", kind) + entry(kind, val)
    weights = b""
    for k, shape in shapes.items():
        buf += (
            string(k + ".weight")
            + pack("I", len(shape))
            + pack("Q" * len(shape), *shape)
            + pack("IQ", 0, len(weights))
        )
        if k == "token_embd":
            weights += pack("32f", *([1.0] * 32)) * (len(tokens) - 1) + pack(
                "32f", *([-1.0] * 32)
            )
        elif k == "output":
            weights += b"".join(
                pack("32f", *([1.0 if i == 260 else -1.0 if i == 2 else 0.0] * 32))
                for i in range(len(tokens))
            )
        elif len(shape) == 1:
            weights += pack("32f", *([1.0] * 32))
        else:
            weights += bytes(4 * shape[0] * shape[1])
    path.write_bytes(buf + bytes((-len(buf)) % 32) + weights)


def call(node, *args, data=b"", fail=False):
    p = subprocess.run(
        [binary, "--dir", node, *args], input=data, capture_output=True, timeout=15
    )
    if bool(p.returncode) != fail:
        raise RuntimeError(args[0], p.returncode, p.stderr[:300])
    return p.stdout


def main():
    with tempfile.TemporaryDirectory(dir="/tmp") as folder, ExitStack() as cleanup:
        fixture = Path(folder) / "tiny.gguf"
        write_fixture(fixture)
        provider = Path(folder) / "host"
        caller = Path(folder) / "caller"
        setup = [
            sys.executable,
            "-I",
            "-B",
            "extensions/model/setup.py",
            "--scan",
            folder,
            "--dir",
            provider,
            "--loop",
            binary,
            "--no-relay",
            "--name",
            "host",
        ]
        preview = json.loads(subprocess.check_output(setup, timeout=12))
        assert len(preview["candidates"]) == 1 and not provider.exists()
        installed = json.loads(subprocess.check_output([*setup, "--apply"], timeout=20))
        cleanup.callback(call, provider, "down")
        assert installed["grants"] == []
        call(caller, "up", "--name", "caller", "--no-relay")
        cleanup.callback(call, caller, "down")
        link = call(provider, "invite", "--link", "--ttl-hours", "1")
        assert link.startswith(b"loopconnect://join/#")
        call(caller, "join", "-", "--name", "caller", "--no-relay", data=link)
        key = json.loads(call(caller, "--json", "status"))["endpointId"]
        call(provider, "contacts", "add", "Alex", key)
        request = "Let Alex use my AI model 100 times today"
        preview = json.loads(call(provider, "--json", "share", request))
        assert preview["uses"] == 100 and not preview["applied"]
        call(caller, "run", "host/complete", data=b"hello", fail=True)
        applied = json.loads(
            call(
                provider,
                "--json",
                "share",
                "Let Alex use my AI model 1 time for 60 seconds",
                "--apply",
            )
        )
        assert applied["remaining"] == 1
        call(provider, "share", request, "--apply", fail=True)
        out = call(caller, "run", "host/complete", data=b"hello")
        assert out.startswith(b"Z"), out[:30]
        call(caller, "run", "host/complete", data=b"hello", fail=True)
        print("Model generation and one-use grant passed", out[:20])

        def requests(node, *args, data=b""):
            return json.loads(call(node, "--json", "requests", *args, data=data))

        offer = requests(provider, "publish", key, "complete")["offer"]
        assert requests(caller, "list", "host")["offers"][0]["offer"] == offer
        ticket = requests(
            caller, "ask", "host/complete", offer, "tiny", "--stdin", data=b"hello"
        )["ticket"]
        assert requests(provider, "review", ticket)["input"] == "hello"
        requests(provider, "approve", ticket, "2", "120")
        for _ in range(100):
            result = requests(caller, "status", "host/complete", "tiny")
            if result["status"] != "dispatching":
                break
            time.sleep(0.1)
        assert result["status"] == "succeeded" and result["result"].startswith(
            "Z"
        ), result["status"]
        assert requests(provider, "review", ticket)["existingGrant"]["remaining"] == 1
        requests(provider, "revoke", key, "complete")
        call(caller, "run", "host/complete", data=b"hello", fail=True)
        _, used = json.loads((provider / "worker-budget.json").read_text())
        assert used == 2
        print(
            "Reviewed model request, automatic generation, remaining balance and revocation passed"
        )

        bound = Path(folder) / "bound"
        setup[setup.index(provider)] = bound
        setup.extend(["--bind-ttl-secs", "600", "--apply"])
        result = json.loads(subprocess.check_output(setup, timeout=20))
        cleanup.callback(call, bound, "down")
        assert result["action"] == "model.complete"
        assert call(bound, "run", "local/model.complete", data=b"hello").startswith(
            b"Z"
        )
        print("Bound model initialization and local generation passed")


if __name__ == "__main__":
    main()
