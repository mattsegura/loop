# Bounded Capability Sharing

Loop shares individual capabilities through explicit, revocable, bounded grants—never by hardcoding knowledge of specific integrations into Core.

## Trust tiers

- **`scoped_action`** (fixed commands and structured `class` capabilities without task-lease requirements): eligible for `loop share`, bounded offers, and universal requests.
- **`protocol_stream`** (`pipe`, `tcp`, `unix`): exposes an underlying protocol. Visible in **My Loop**, excluded from bounded sharing; use explicit `loop allow` after reviewing the service.
- **`machine_access`** (`shell`, open-argument commands): grants broad host execution. Visible in **My Loop**, excluded from bounded sharing; use explicit `loop allow`.

## Pair, verify, and share

```sh
# 1. Pair and verify full endpoint IDs
loop invite --link --ttl-hours 1
loop --json peers
loop contacts add Alex FULL_ENDPOINT_ID

# 2. Preview, then apply a bounded grant for any scoped capability
loop share build --with Alex --uses 10 --for 2h
loop share build --with Alex --uses 10 --for 2h --apply

# Sentence shorthand also works for any target name
loop share 'Let Alex use build 10 times today' --apply
```

Adding `--replace` intentionally resets an existing grant's remaining budget. Manage live grants in **Shares** or via `loop requests pause|reduce|resume|revoke ENDPOINT TARGET`.
