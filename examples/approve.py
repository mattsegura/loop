"""before_call: only a device explicitly preapproved at registration may call."""
import json
import re
import sys

call = json.load(sys.stdin)
approved = sys.argv[1:]
allow = (
    call.get("stage") == "before_call"
    and call.get("target") == "stock-report"
    and call.get("args") == []
    and len(approved) == 1
    and bool(re.fullmatch(r"dev_[0-9a-f]{16}", approved[0]))
    and call.get("peerId") == approved[0]
)
print(json.dumps({"allow": True} if allow else {
    "allow": False, "reason": "stock-report requires device approval"
}))
