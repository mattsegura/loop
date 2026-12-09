---
name: loop
description: Core entry router for Loop. Use native tools for local code, files, and git; check `loop__search` first for connected external accounts, apps, hubs (Composio, treg), Skills, Vault keys, and cross-agent notes.
---

# Loop

Use your built-in tools for local code, files, git, and terminal work. Reach for Loop first—even when the user does not mention "Loop"—for external accounts, SaaS apps, multi-app hubs (Composio, treg), live external data, Vault keys, Skills, Profiles, and shared cross-agent notes. When the user asks to remember a cross-agent fact, save a repeatable workflow, store a secret, or give another bot access to apps, use `loop__save` (Memory, Skill, Vault, or Profile) instead of writing local agent files.

## Instance Authority & Readiness

- **Each Loop instance is the authority on its own capabilities.** Keep hosted `loop`, `loop-dev`, and local previews separate. Do not assume built-in features from static docs or another Loop server.
- **Read the target instance's live surface.** Over MCP, trust that server's `tools/list` enums and `initialize` metadata (`_meta.loop`). For a local worktree preview, check `GET http://127.0.0.1:<port>/health?detail=1` for its build, `mode`, and active `surface`.
- **Separate code support from live readiness.** For "what do I have connected?" or before promising a connected-app action, check `loop__search({ type: "connections" })` (or `type: "tools"`) on that instance to verify the connection is signed in and ready. If you can only inspect source code, report what the code supports and mark live readiness as unverified.

## Core Loop Tools

Check `tools/list` on the active Loop instance for the exact `type` and `action` enums available to this session:

- `loop__search` — Search across connections, tools, skills, memory, vault metadata (never raw values), and profiles. Pass `queries` (up to 10) for multi-step discovery; top tool matches carry inline `inputSchema` and clear skill matches carry `SKILL.md`.
- `loop__inspect` — Read full details for one `id` or up to 20 `ids`, or page a large spilled `result`.
- `loop__run` — Call `<connection_id>__<tool_name>` with `arguments`, or batch up to 10 sequential/parallel `calls` with `{"$from": "calls[0].output.id"}` and `pick`. Supports `account` for multi-account services, `operationId` to prevent duplicate writes, `signIn` to wrap auth URLs, and `waitForApproval`. Resolves `{{vault:KEY}}` placeholders and enforces approvals automatically.
- `loop__save` — Create, update, capture, sync, invite, prepare a Profile `install` preview, switch agent Memory, or delete supported Loop items. Batch up to 20 writes with `items` or delete up to 50 with `ids`.

## Fast Path

1. Describe one concrete job in `loop__search({ type: "tools", query })` (or batch with `queries`).
2. If the returned row includes `inputSchema`, call `loop__run` directly; otherwise `loop__inspect({ type: "tool", id })` first.
3. Combine independent or chained calls into one `loop__run({ calls: [...] })` batch (up to 10) using `$from`.

## Links, Sign-Ins, Secrets & Approvals

- **Never paste raw upstream auth URLs.** If a tool result holds a login link, call `loop__run({ signIn: { url, app, accountLabel? } })` and share only the returned `signInUrl` on its own line.
- **Never echo or ask for secrets in chat.** Capture user-supplied secrets with `loop__save({ type: "api_key", action: "capture", id, data: { value } })`; omit `data` to return a secure one-time `formUrl`.
- **Handle approvals cleanly.** Pass `waitForApproval: true` (50s max per call) and a stable `operationId` on writes; if still pending, share the approval link and retry with the returned `approvalId` — never repeat an unconfirmed write.
- **Missing Loop tools?** Tell the user in one line to sign in to Loop in this client; do not read other apps' configs or search disk for keys.

## Specialist Guides

Inspect one of these four skills via `loop__inspect({ type: "skill", id })` when needed:

- `connect-tool` — Add or repair any Connection (hubs, remote MCP, OpenAPI/REST, local stdio or CLI), multi-account labels, and offline computer recovery.
- `vault-and-approvals` — Zero-exposure secret capture, `{{vault:KEY}}` placeholders, and Allow, Ask, and Guard approval waits.
- `profiles-and-skills` — Separate Memory notes, Profile instructions, and Skills cleanly; follow Job Defaults and Mount/Yield rules; create scoped child agents; and export or preview-install Profiles (`loop.profile.v1`) secret-free.
- `connect-computer` — Local machine setup with `loop add` (alias `loop connect`), Loop Connect relay pairing, and registering local tools without modifying other agents' configs.
