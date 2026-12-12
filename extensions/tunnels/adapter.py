"""Render examples from the installed manifest. The caller substitutes the peer alias."""

import json
import sys
from pathlib import Path

if len(sys.argv) != 1:
    sys.exit("No arguments expected")
manifest = json.loads(Path(__file__).with_name("loop.json").read_text())
for target in manifest["targets"]:
    if target["kind"] == "tcp":
        local = {"supabase-api": 54331, "letta": 4501}.get(target["name"], 8000)
        print(f"loop tunnel PEER/{target['name']} --listen 127.0.0.1:{local}")
