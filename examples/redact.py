"""after_call: release only a validated count, never raw output or diagnostics."""
import json
import sys

call = json.load(sys.stdin)
if call["stage"] != "after_call" or call["target"] != "stock-report":
    sys.exit("unexpected hook context")

# Omitting exitCode preserves the command's exit status. Never forward raw stderr.
reply = {"stdout": "", "stderr": ""}
if call["exitCode"] == 0 and not call["timedOut"]:
    count = json.loads(call["stdout"])["available"]
    if type(count) is not int or not 0 <= count <= 1_000_000:
        sys.exit("invalid fixture count")
    reply["stdout"] = json.dumps({"available": count}) + "\n"
else:
    reply["stderr"] = "stock-report did not complete\n"
print(json.dumps(reply))
