---
name: loop-connect
description: Discover and call MCP servers, A2A agents, and CLI tools across your connected computers over Loop (encrypted iroh P2P with Vault secrets and owner approvals).
---

# Loop

Loop connects your machines and exposes shared capabilities (MCP servers, A2A agents, and CLI commands) over one `0600` local socket (`connect.sock`).

## Which interface to use

- **If you have a shell (Claude Code, Codex, OpenCode, Pi):** use the CLI directly for zero MCP schema overhead and native piping:
  1. `loop map [query]` (add `--device <peer>` or `--json`) — shows online machines and compact call signatures (`device/capability(arg: type)`).
  2. `loop call <target> --args '{...}' --json` — calls any local or remote capability (`device/capability` or bare `capability` when unique).
- **If you do not have a shell (or are using MCP):** use the unified **`loop`** MCP server (`loop_map` and `loop_call`):
  1. **`loop_map({ query?, device?, verbose? })`** — returns online machines and compact call signatures in one turn.
  2. **`loop_call({ target, args?, approvalId?, callId?, calls? })`** — calls one capability, fans out parallel `calls: [...]`, resumes an approved call, or waits on a slow remote job (`callId`).

## Guardrails

- **Secrets:** Never ask the user to paste API keys or passwords into chat. Reference stored keys as `{{vault:KEY}}` inside arguments; Loop injects them on the target computer and redacts them from responses. For `vault_missing`, give the owner the recovery command returned for the target machine.
- **Approvals:** For `approval_required`, tell the owner which machine needs approval and give them the returned command (`loop approve <id>`). After approval, pass the returned `retryWith` object to `loop_call` to continue the original request.
- **Long-running remote jobs:** If `loop_call` returns `status: "running"` with a `callId`, call `loop_call({ callId })` to wait for completion without re-invoking the action.
- **Sharing & pairing:** Share tools with `loop expose <url|:port|./script>` or `loop expose -- <command>`, remove with `loop unexpose <name>`, import local agent MCP servers with `loop import`, scope folders with `loop use <patterns...>`, pair across NATs with `loop invite` -> `loop join <loop1_ticket>`, and check health with `loop doctor`.
