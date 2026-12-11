#!/bin/sh
# Run from any directory; LOOP_BIN defaults to the loop executable on PATH.
set -eu
umask 077
EX=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
PY=$(command -v python3)
BIN=$(command -v "${LOOP_BIN:-loop}") || { echo 'Set LOOP_BIN to a Loop v4 executable' >&2; exit 1; }
case $BIN in /*) ;; *) BIN=$PWD/$BIN ;; esac
case $("$BIN" --version) in 'loop 4.'*) ;; *) echo 'Loop v4 required' >&2; exit 1 ;; esac
WORK=$(mktemp -d "$EX/.smoke.XXXXXXXX")
cd "$WORK"
# A fresh relative --dir keeps the Unix socket name short even in deep checkouts.
ctl() { action=$1; shift; "$BIN" "$action" --dir state "$@"; }
cleanup() { ctl down >/dev/null 2>&1 || :; cd "$EX"; rm -rf "$WORK"; }
trap cleanup 0
trap 'exit 1' HUP INT TERM
unset LOOP_IROH_RELAY_URL
ctl up --name demo-stock --no-relay >/dev/null
ctl hook add stock-approval --on before_call --target stock-report -- "$PY" -I "$EX/approve.py" >/dev/null
ctl hook add stock-redaction --on after_call --target stock-report -- "$PY" -I "$EX/redact.py" >/dev/null
ctl expose cmd stock-report --no-args --timeout 5 -- "$PY" -I "$EX/stock.py" >/dev/null

# Require the exact failure reason, not just a nonzero CLI exit.
expect_denied() {
    rc=0; ctl run --json local/stock-report "$@" </dev/null >reply || rc=$?
    [ "$rc" -eq 126 ]
    "$PY" -I -c 'import json; r=json.load(open("reply")); assert not r["ok"] and r["exitCode"] == 126 and not r["stdout"] and not r["stderr"] and r["error"]'
}
expect_denied
grep -q 'requires device approval' reply
DEVICE=$(ctl status --json | "$PY" -I -c 'import json,sys; print(json.load(sys.stdin)["deviceId"])')
ctl hook add stock-approval --on before_call --target stock-report -- "$PY" -I "$EX/approve.py" "$DEVICE" >/dev/null
ctl run --json local/stock-report </dev/null >reply
"$PY" -I -c 'import json; r=json.load(open("reply")); assert r["ok"] and not r["stderr"] and json.loads(r["stdout"]) == {"available": 12}'
expect_denied -- extra
grep -q "does not allow caller arguments" reply

# Verify independent constraints and the redactor's treatment of new fields and stderr.
"$PY" -I "$EX/stock.py" | grep -q 'DEMO-BLUE-SHELF'
if "$PY" -I "$EX/stock.py" extra >/dev/null 2>&1; then echo 'unexpected argument accepted' >&2; exit 1; fi
printf '%s\n' '{"stage":"after_call","target":"stock-report","exitCode":0,"timedOut":false,"stdout":"{\"available\":7,\"newField\":\"DEMO\"}","stderr":"DEMO diagnostic"}' | "$PY" -I "$EX/redact.py" >reply
"$PY" -I -c 'import json; r=json.load(open("reply")); assert r == {"stderr":"", "stdout":"{\"available\": 7}\n"}'
# A matching peer name is irrelevant; the supplied identity must match the registration.
printf '%s\n' '{"stage":"before_call","target":"stock-report","args":[],"remote":true,"peer":"demo-stock","peerId":"dev_0000000000000001"}' | "$PY" -I "$EX/approve.py" dev_0000000000000002 >reply
"$PY" -I -c 'import json; assert json.load(open("reply"))["allow"] is False'
printf '%s\n' '{"stage":"after_call","target":"stock-report","exitCode":0,"timedOut":false,"stdout":"{}","stderr":"DEMO diagnostic"}' >event
if "$PY" -I "$EX/redact.py" <event >reply 2>/dev/null; then echo 'malformed result accepted' >&2; exit 1; fi
[ ! -s reply ]
printf '%s\n' 'PASS: default denial, device approval, redacted stock count, rejected arguments and suppressed diagnostics'
