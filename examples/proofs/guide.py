"""External Doop action. No caller-supplied tool, topic, arguments or credentials."""

import json
from pathlib import Path
import runpy
import sys

if sys.stdin.buffer.read(1):
    sys.exit("This action has no inputs")
bridge = runpy.run_path(sys.argv[1])
plan = json.loads(Path(sys.argv[2]).read_text())
if plan["only"] != ["get_guide"] or plan["connection"] != "doop_design":
    sys.exit("Expected only the Doop guide")
try:
    result = bridge["dispatch"](
        plan,
        dict(
            method="tools/call",
            params=dict(name="get_guide", arguments={"topic": "doop-instructions"}),
        ),
    )
    if result.get("isError"):
        sys.exit("Guide request failed")
    print(
        "\n".join(item["text"] for item in result["content"] if item["type"] == "text")
    )
except Exception:
    sys.exit("Guide unavailable")
