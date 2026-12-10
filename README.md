# Loop

Loop is one personal gateway for all your AI agents — Claude Code, Antigravity CLI, Codex, Cursor, Claude Desktop, Muse, Grok Bot, OpenBot, and more. Keep your **Connections**, **Profiles**, **Skills**, **Memory**, **Vault** secrets, and **Approval** rules in one place so every agent gets the right tools with zero secret exposure and zero context rot.

Loop runs locally on loopback (`127.0.0.1`) or as a hosted workspace (`useloop.sh`), bridges remote MCP servers, multi-app hubs (**Composio**, **treg**), OpenAPI/GraphQL/REST APIs, and local `stdio` / `loop-cli-tool` CLI programs behind a streamlined **4-tool MCP surface**, and manages everything from one dashboard.

What Loop is and why it is built this way, in one page: [docs/vision.md](docs/vision.md).

![Loop Home dashboard](docs/screenshots/home.png)

| Vault (Encrypted Secrets & Approvals) | Settings (Agents, People & Security) |
| --- | --- |
| ![Loop Vault](docs/screenshots/vault.png) | ![Loop Settings](docs/screenshots/settings.png) |

## Quick Start

Requires **Node.js 22.13+**. Local Loop runs on `127.0.0.1:8799` with unlimited connections and local agents. To pair this computer with hosted Loop, run `loop pair <CODE>`. Pairing starts a separate relay.

**Install and start (macOS / Linux):**

```sh
curl -fsSL https://useloop.sh/install.sh | sh
loop start
```

Or run from a git checkout:

```sh
npm install
npm start
```

Open the dashboard at **http://127.0.0.1:8799/**. On macOS, you can also run `./start.command` (set `LOOP_NO_OPEN=1` to skip opening the browser). If you run Loop as a launchd service (`local.loop-gateway`), run `npm run restart` after server edits.

**Connect your local agents & pair this computer in one command:**

```sh
loop connect                          # OAuth device login + link installed agents + sync loop skill
loop connect --oauth                  # write zero-prompt OAuth entries directly across local agents
loop connect --claim <CODE>           # claim a single-use agent handoff code without browser sign-in
loop connect --url https://useloop.sh # connect local agents to hosted Loop Cloud
loop connect --pair <CODE>            # pair this computer for Loop Connect relay
```

**Manage Profiles, Job Defaults, and Capability Map from the CLI:**

```sh
loop profile export <id> [--json]              # export a secret-free loop.profile.v1 bundle + Markdown prompt
loop profile import <file-or-link> [--dry-run] # preview or import a Profile bundle, link, or prompt
loop defaults [list|set <job> <target>|delete <id>]
loop capability-map [--profile <p>] [--agent <id>]
```

`loop connect` adds only Loop and **never deletes or modifies other local MCP entries** in Claude Code, Antigravity CLI, Codex, Cursor, or any other agent config.

**Updates (explicit, SHA-256 verified, with rollback):**

```sh
loop check                 # check for a newer release
loop update                # download, verify SHA-256, smoke-test, swap, and restart
loop update --agents-only  # refresh hosted agent skill only
loop rollback              # switch back to the previous release
```

## Built-in MCP surface

Loop exposes six core tools on `/mcp`: `loop__search`, `loop__inspect`, `loop__run`, `loop__write`, `loop__handoff` and `loop__resume` (plus direct upstream tools when an agent uses `direct` or selected-action mode). `loop__save` is a legacy alias of `loop__write` and `loop__handoff` that older clients still call.

| Tool | Description |
| --- | --- |
| `loop__search` | Read-only search across `all`, `tools`, `connections`, `catalog` (the apps that Loop can add), `skills`, `memory`, `vault` metadata (never raw values), `profiles`, and `status` (what waits for the user). Pass `queries` (up to 10) for multi-step discovery; top tool matches carry inline `inputSchema`, and clear skill matches carry `SKILL.md`. `type: "memory"` without a query returns the `<200`-line Memory index. |
| `loop__inspect` | Full details for one `id` or up to 20 `ids`: `tool`, `connection`, `skill`, `memory`, `profile`, or paged large tool output (`result`). |
| `loop__run` | Execute `<connection_id>__<tool_name>` with `arguments`, or batch up to 10 sequential/parallel `calls` with `{"$from": "calls[0].output.id"}` and `pick`. Supports `account`, `operationId`, `{{vault:KEY}}` placeholder injection, secret redaction, Allow/Ask/Guard approvals, and `signIn` links. |
| `loop__write` | Create, update, sync, invite, prepare a Profile `install` preview, or delete a `connection` (by address, or by the `catalogId` of an app), `skill`, `memory` note, `profile`, `agent`, `invite`, `job_default`, or Vault entry (`api_key`, `login`, `payment`, `note` via `action: "capture"`). Batch up to 20 writes with `items` or delete up to 50 with `ids`. Toggle an agent's own Memory with `type: "agent", action: "memory"`. |
| `loop__handoff` | Hand a step to a person: a sign-in or connect link, a page to type a key (`api_key` capture), an approval, or a link that connects another agent. Returns the URL to share once and a `continuationId`. |
| `loop__resume` | Pick up paused work after the user finished the step: `loop__resume({ continuationId })`. `loop__search({ type: "status" })` lists what waits. |

When Memory is enabled for an agent, Loop appends a compact **`<200`-line Memory index** (owner-approved pins inline, other notes as one-line titles) to MCP `instructions` on connect.

## The 5 Core Bundled Skills

Loop ships five focused, plain-English skills under `skills/`:

| Skill | Scope | Purpose |
| --- | --- | --- |
| `loop` | Cloud & Local | Core entry router: native tools for local code/files/git, `loop__search` first for external tools/accounts/notes, the 4-tool surface, batch calls, and safe link/secret/approval handling. |
| `connect-tool` | Cloud & Local | Capability ladder to add or repair any tool: connected hubs (Composio, treg) → app of the Loop Catalog → remote MCP (OAuth 2.1 / Vault bearer) → OpenAPI/REST → local `stdio` or `loop-cli-tool` CLI → repair loop, multi-account labels, and offline computer recovery. |
| `vault-and-approvals` | Cloud & Local | Zero-exposure credential capture (`action: "capture"` / one-time `formUrl`), `{{vault:KEY}}` placeholders, and Allow, Ask, and Guard waits (50s cap + `approvalId` retry). |
| `profiles-and-skills` | Cloud & Local | Clean separation of Memory notes (`<200`-line index, pins, External mode), Profile instructions, and reusable Skills (`SKILL.md` with zero local paths or secrets), plus secret-free Profile export. |
| `connect-computer` | Local only | Developer workstation setup: `loop connect`, Loop Connect computer relay pairing, and registering local tools in Loop without editing other agents' local config files. |

## Core Architecture

### Connections, Accounts, Capability Map & Job Defaults
- **Multi-transport gateway:** Connect multi-app hubs (**Composio**, **treg**), remote **Cloud** MCP servers (Streamable HTTP with SSE fallback, OAuth 2.1 with RFC 9728/8414/8707/9207 + PKCE + DCR), **OpenAPI** specs (one tool per operation), **GraphQL** endpoints, plain **REST** APIs (`rest_read`, `rest_write`, `rest_delete`), and **Local** `stdio` MCP servers or `loop-cli-tool` CLI commands (no shell, `--program` + `--allow` allowlists, Vault `env`).
- **Multi-account labels:** Separate multiple Accounts of the same service by **Label** (`Personal`, `Work`, `Prod`), **Place** (`Cloud` or a paired computer), and **Default**.
- **Capability Map & Job Defaults:** `loop__search` matches jobs to the right tool across your workspace and honors your configured **Job Defaults** when multiple connections can perform the same job.
- **Portable Profile bundles (`loop.profile.v1`):** Export any Profile (`GET /api/profiles/:id/export` or `loop profile export <id>`) as a secret-free Markdown prompt, install link (`#install=...`), or JSON bundle carrying instructions, Skills, Job Defaults, approval hints, and non-secret Connection descriptors (never Vault values, OAuth tokens, local commands/paths, or Memory notes). Import safely with preview and confirmation (`POST /api/profiles/import` or `loop profile import`).
- **Connect Links:** Generate a single-use Connect Link (`loop__write({ type: "connection", action: "invite", ... })`) so someone else can connect an account without needing a Loop login.

### Profiles, Mount / Yield & Agents
- **Profiles (and General):** Group the exact Connections, selected tools, Skills, Profile instructions, and scoped Memory notes needed for one role, product, or repository. Profiles prevent context rot without blocking native host tools. **General** is the default account-wide profile.
- **Mount / Yield:** Choose per Agent and Connection whether Loop **Mounts** it (default), **Yields** to the host app's own built-in tool for that service (hiding duplicates from discovery), or **Coexists** with clear labels. Mount never widens access.
- **Per-agent identities:** Every agent connects with its own OAuth 2.1 grant or `loop_` bearer token, its own Profile/Connection/Skill grants, Memory toggle, and 30-day activity log (`loop activity`).

### Plain Markdown Memory
- Short Markdown notes stored in `memory.json`, scoped globally or to a Profile.
- **Compact `<200`-line startup index:** Owner-approved pins appear inline; other notes appear as one-line titles.
- **Per-agent toggle & External mode:** Any agent can turn its own Memory on or off (`loop__write({ type: "agent", action: "memory", data: { memory: "on"|"off" } })`), and workspaces can switch Memory to **External mode** to delegate storage to a connected backend such as **Mem0**, **Supermemory**, or **Obsidian**.

### Vault & Approvals (Allow / Ask / Guard)
- **AES-256-GCM encryption at rest:** `vault.json` encrypted with a 32-byte owner-only key (`vault.key` mode `0600`, or wrapped `vault.dek` via `LOOP_VAULT_KEK` on servers). Only the signed-in owner on the Loop web page can reveal values or change Guard rules.
- **Zero exposure:** Agents receive only metadata and `viewInLoop` links, reference secrets as `{{vault:KEY}}`, and never see raw values; Loop redacts secrets (including encoded/escaped variants) across tool outputs, errors, and logs.
- **Three approval modes (strictest rule wins):**
  - **Allow** — runs immediately and logs.
  - **Ask** — pauses for confirmation in chat, by text, or in the dashboard.
  - **Guard** — requires one-time confirmation directly on the signed-in Loop web page (cannot be approved by chat or text).

### Loop Connect (Computer Relay)
- Pair a workstation with hosted Loop Cloud (`loop connect --pair <CODE>` or `loop pair <CODE>`) and use `loop share <program>` to share a local CLI with remote agents. The relay of a paired computer starts again at each login (launchd on macOS, `systemd --user` on Linux; `loop relay stop` removes the service, and `LOOP_NO_RELAY_SERVICE=1` skips service installation).
- Local tools keep running on your computer; if the machine goes offline, agents receive an explicit offline status and `nextStep` recovery instructions.

## Connecting Agents Manually

### Claude Code
```sh
claude mcp add --transport http --scope user loop http://127.0.0.1:8799/mcp
```
Then run `/mcp` → `loop` → **Authenticate**. (Or use the Loop plugin for hosted Loop — see [docs/plugin-bundle.md](docs/plugin-bundle.md).)

### Codex
```sh
codex mcp add loop --url http://127.0.0.1:8799/mcp
codex mcp login loop
```

### Cursor, Antigravity CLI & JSON Configs
```json
{
  "mcpServers": {
    "loop": {
      "url": "http://127.0.0.1:8799/mcp",
      "headers": { "Authorization": "Bearer loop_…" }
    }
  }
}
```

### Stdio Bridge (`stdio.mjs`)
For MCP clients that only support `stdio` servers:
```json
{
  "mcpServers": {
    "loop": {
      "command": "node",
      "args": ["/absolute/path/to/loop/stdio.mjs"],
      "env": {
        "LOOP_HUB_URL": "http://127.0.0.1:8799/mcp",
        "LOOP_HUB_TOKEN": "loop_…"
      }
    }
  }
}
```

### Hosted Bots
Open **Agents → Add agent** in Loop to connect Grok Bot, Claude Duet, Meta Muse, OpenMausBot, CopilotKit OpenBot, Orca, or OpenClaw against `https://useloop.sh/mcp`. See [docs/agent-identities.md](docs/agent-identities.md) for per-requester identity setups.

## User Sign-In & Environment Variables

Users open hosted Loop, sign in with an email code, a passkey, or Google/GitHub (self-hosted [Better Auth](https://www.better-auth.com)), and land in their own isolated workspace. To restore an existing local Mac workspace under a signed-in account, use **Settings → Restore this Mac's existing workspace**.

| Variable | Default | Description |
| --- | --- | --- |
| `BETTER_AUTH_SECRET` | (unset) | Hosted/multi-user sign-in only: random secret of 32+ characters that signs sessions and cookies (nobody can sign in to a `LOOP_HOSTED=1` server without it; server-side only). |
| `RESEND_API_KEY` / `LOOP_EMAIL_FROM` | (unset) / `Loop <auth@useloop.sh>` | Hosted sign-in only: Resend API key and sender for the 6-digit email sign-in code. |
| `LOOP_HOSTED` | (unset) | Set to `1` for hosted mode (disables host discovery; enforces public HTTPS outbound policy on port 443). |
| `LOOP_TRUSTED_MCP_ORIGINS` | (any public HTTPS origin on 443) | Optional comma-separated allowlist of public HTTPS origins for hosted workspaces. |
| `LOOP_HUB_PORT` | `8799` | Local port for the web UI and `/mcp` gateway. |
| `LOOP_HUB_DATA` | macOS: `~/Library/Application Support/Loop Hub`<br>Linux: `$XDG_DATA_HOME/loop-hub` | Workspace storage directory (`config.json`, `memory.json`, `vault.json`, `vault.key`/`vault.dek`, `activity.jsonl`). |
| `LOOP_VAULT_KEK` / `LOOP_VAULT_KEK_FILE` | (unset) | Key-encryption key wrapping `vault.dek` on servers (see [docs/vault-sealing-and-backup-runbook.md](docs/vault-sealing-and-backup-runbook.md)). |
| `LOOP_NO_SKILL_STUBS` | (unset) | Set to `1` to disable pinned skill stub sync at server startup. |
| `LOOP_HUB_ALLOWED_HOSTS` | (none) | Extra comma-separated `host:port` values Loop accepts besides loopback (`127.0.0.1`, `localhost`, `[::1]`). |
| `OTEL_EXPORTER_OTLP_ENDPOINT` / `LANGFUSE_*` | (unset) | Optional redacted OpenTelemetry spans for MCP calls (see [docs/observability.md](docs/observability.md)). |

## Security

- **Authentication & host guards:** Signed `HttpOnly` Better Auth session cookies backed by SQLite sessions, with a same-origin (CSRF) check, on hosted workspaces; strict loopback `Host` and cross-site `Origin`/`Sec-Fetch-Site` guards locally.
- **Destination-bound credentials:** Vault secrets and OAuth tokens are bound to their Connection's origin or command/args/cwd. Adding local commands or changing destinations requires owner approval; OAuth tokens are never forwarded to a new origin.
- **Vault isolation & redaction:** External/pasted configs cannot reference pre-existing `{{vault:...}}` keys; plaintext keys entered in setup move automatically into the Vault; sent secrets and OAuth tokens (including encoded/escaped forms) are redacted across outputs, errors, and logs.
- **Hardened OAuth & outbound policy:** Enforces RFC 9728, RFC 8414, RFC 8707, RFC 9207, and PKCE `S256`, blocks private/internal IPs and loopback pivots on hosted workspaces, and isolates every OAuth agent grant.
- **Minimal `stdio` environment:** Local child processes receive a minimal environment plus explicitly configured `env` rather than Loop's full `process.env`.

## Plans & Pricing

Loop's local gateway, encrypted Vault, per-agent keys, Approvals, Profiles, Skills, and Memory are **100% free and open source under AGPL-3.0** on 1 local computer with unlimited connections and local agents.

| Plan | Price | What's Included |
| --- | --- | --- |
| **Loop (Local)** | Free forever | 1 local computer (`127.0.0.1`), local-only, unlimited remote & local `stdio`/CLI Connections, unlimited local agents, encrypted Vault, Approvals, Profiles, Skills, and Memory. |
| **Loop Connect** | $12 / mo *(+$5 / extra device)* | Hosted Loop Cloud (`useloop.sh`), **2 paired computers included** with live local `stdio`/CLI relay, unlimited connections & agents, Profile sharing, Loop Text approvals, and 30-day activity history. |
| **Loop Team** *(Waitlist)* | $24 / seat / mo | Shared team Vaults, Connections & Profiles, unlimited devices, org-wide approval policies & RBAC, instant offboarding, 365-day audit logs. |
| **Enterprise & Commercial** *(Waitlist)* | Custom | SSO/SAML/SCIM, SIEM export, BYOK/KMS Vault encryption, unlimited devices, and commercial (non-AGPL) licensing. |

## Documentation

- [GLOSSARY.md](GLOSSARY.md) — Core terms (Connections, Accounts, Profiles, Capability Map, Job Defaults, Mount/Yield, Skills, Memory, Vault, Approvals, Agents, Connect Links, Loop Connect).
- [docs/mcp-protocol.md](docs/mcp-protocol.md) — Streamable HTTP, MCP `2026-07-28`..`2024-11-05`, 4-tool surface, MCP Tasks (approval/sign-in waits), and MCP Events.
- [docs/plugin-bundle.md](docs/plugin-bundle.md) — Installing the zero-secret Loop plugin for Claude Code and Codex.
- [docs/skill-maintenance.md](docs/skill-maintenance.md) — Maintaining the 5 bundled skills and evaluating changes.
- [docs/agent-identities.md](docs/agent-identities.md) — Per-agent and per-requester identity patterns.
- [docs/observability.md](docs/observability.md) — OpenTelemetry and Langfuse trace setup.
- [docs/vault-sealing-and-backup-runbook.md](docs/vault-sealing-and-backup-runbook.md) — Server Vault KEK wrapping and backups.

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CLA.md](CLA.md), [SECURITY.md](SECURITY.md), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Loop is licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`). For hosted plans (`Loop Connect`) or commercial licensing, visit [useloop.sh](https://useloop.sh).
