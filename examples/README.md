# Read-only stock report

This Loop v4 example exposes one no-argument command. It reads only the adjacent `stock.json` fixture. A `before_call` hook requires an operator-approved device ID; an `after_call` hook returns only the stock count, dropping the demo bin label, any extra fields, and raw stderr. There are no real inventory records or credentials in the fixture.

## Try it locally

From the repository root, with Loop v4 and Python 3 on `PATH`:

```sh
./examples/smoke.sh
# Or select a source-built v4 executable:
LOOP_BIN="$PWD/target/debug/loop" ./examples/smoke.sh
```

The smoke test starts a disposable daemon without a relay or paired peers, exercises denial, approval and redaction, then shuts it down and removes its temporary state.

## Register on a host

On a running v4 daemon, from the repository root, reserve the three example names below. Use an operator-owned checkout and interpreter that peers cannot modify. Install both hooks **before** exposing the command:

```sh
EX=$(cd examples && pwd -P)
PY=$(command -v python3)
loop hook add stock-approval --on before_call --target stock-report -- "$PY" -I "$EX/approve.py"
loop hook add stock-redaction --on after_call --target stock-report -- "$PY" -I "$EX/redact.py"
loop expose cmd stock-report --no-args --timeout 5 -- "$PY" -I "$EX/stock.py"
loop run local/stock-report   # denied until approved, even locally

# Preapprove this host for the local demo. Re-adding the same hook replaces it.
DEVICE=$(loop status --json | "$PY" -I -c 'import json,sys; print(json.load(sys.stdin)["deviceId"])')
loop hook add stock-approval --on before_call --target stock-report -- "$PY" -I "$EX/approve.py" "$DEVICE"
loop run local/stock-report   # {"available": 12}
```

This is standing approval, not an interactive prompt. For a paired remote caller, verify its endpoint identity with the operator and use its displayed `deviceId` instead of the host ID. The hook sees a shortened ID and is an extra check, not a replacement for Loop's authenticated peer permissions. Grant that peer only `stock-report` (`loop allow <peer> --only stock-report`). Loop supplies the hook identity; the caller cannot select an approved ID via command arguments.

To return to deny-all, re-add `stock-approval` without `"$DEVICE"`; do **not** disable the hook. To remove the demo entirely, remove the target first:

```sh
loop unexpose stock-report
loop hook remove stock-approval
loop hook remove stock-redaction
```
