#!/usr/bin/env python3
"""Assemble the Loop staging downloads in a disposable Cloud build directory."""
import argparse
import hashlib
import json
import shutil
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "darwin-arm64": "aarch64-apple-darwin",
    "darwin-x64": "x86_64-apple-darwin",
    "linux-arm64": "aarch64-unknown-linux-musl",
    "linux-x64": "x86_64-unknown-linux-musl",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("context", type=Path, help="a fresh Cloud archive outside the checkouts")
    args = parser.parse_args()
    cloud = args.context.resolve()
    config = cloud / "deploy/fly.staging.toml"
    if (cloud / ".git").exists() or cloud == ROOT.parent / "cloud":
        parser.error("Use a disposable build directory. The installer is replaced.")
    if not config.is_file() or tomllib.loads(config.read_text())["app"] != "loop-cloud-staging":
        parser.error("Expected the Loop Cloud staging configuration")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    installer = ROOT / "scripts/install-staging.sh"
    if f"/core/v{version}\n" not in installer.read_text():
        parser.error("Update the staging installer version before packaging")
    newest = max(p.stat().st_mtime for p in [
        ROOT / "Cargo.toml", ROOT / "Cargo.lock", *(ROOT / "src").rglob("*.rs")
    ])
    binaries = {name: ROOT / "target" / target / "release/loop" for name, target in TARGETS.items()}
    for path in binaries.values():
        if not path.is_file() or path.stat().st_mtime < newest:
            parser.error(f"Missing or out-of-date release binary at {path}")
    out = cloud / f"public/core/v{version}"
    out.mkdir(exist_ok=False, parents=True)
    for name, binary in binaries.items():
        shutil.copyfile(binary, out / f"loop-{name}")
    shutil.copyfile(installer, cloud / "public/install")
    shutil.copyfile(installer, out / "install.sh")
    shutil.copyfile(ROOT / "skills/loop/SKILL.md", out / "SKILL.md")
    mcp = json.loads((ROOT / ".mcp.json").read_text())
    mcp["mcpServers"]["loop"]["url"] = "https://staging.useloop.sh/mcp"
    (out / "mcp.json").write_text(json.dumps(mcp, indent=2) + "\n")
    sums = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(out.iterdir())]
    (out / "SHA256SUMS.txt").write_text("".join(sums))


if __name__ == "__main__":
    main()
