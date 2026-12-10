# MCP Protocol Support

Loop speaks MCP to agents on `POST /mcp` (and through `stdio.mjs`, which forwards to it). This document describes Loop's streamlined 4-tool MCP surface, protocol version support (`2026-07-28` through `2024-11-05`), `subscriptions/listen`, MCP Tasks for approval/sign-in waits, and MCP Events. The implementation lives in `lib/mcp/protocol.mjs`, `lib/mcp/tool-schemas.mjs`, `lib/mcp/surface-compiler.mjs`, `lib/mcp/subscriptions.mjs`, `lib/mcp/mcp-tasks.mjs`, `lib/mcp/mcp-events.mjs`, and `lib/mcp/handlers/`.

## The 4-Tool MCP Surface

On `tools/list`, Loop exposes exactly four built-in tools (upstream tools also appear directly when an agent uses `direct` mode or explicit selected actions):

1. `loop__search` — `type`: `all | tools | connections | catalog | skills | memory | vault | profiles | status`. `catalog` is the list of apps that Loop can add, with the ones the caller has; `status` is what waits for the user and what this agent did. Supports `queries` (up to 10), `profile`, `connection`, `includeSchemas`, `includeContent`, and `format` (`json` or `markdown`). Honors **Job Defaults** and **Mount / Yield** visibility per agent.
2. `loop__inspect` — `type`: `tool | connection | skill | memory | profile | result` (paged large results via `spill_…` handles), for one `id` or up to 20 `ids`.
3. `loop__run` — executes `<connection_id>__<tool_name>` with `arguments`, or up to 10 `calls` with `$from` references, `pick`, `parallel`, and `stopOnError`. Supports `account` for multi-account services and `operationId` for safe non-duplicating writes. Resolves `{{vault:KEY}}` placeholders, redacts secrets, enforces Allow/Ask/Guard policies, and tracks `signIn` links.
4. `loop__save` — `type`: `connection | skill | memory | profile | agent | api_key | login | payment | note | invite | job_default`; `action`: `save | capture | delete | sync | invite | enter | exit | add_tools | install | memory`. Supports batch `items` (up to 20) and batch deletes via `ids` (up to 50). `type: "profile", action: "install"` prepares a safe preview + `#install=...` dashboard link for a `loop.profile.v1` bundle without writing anything. `type: "connection"` with `data.catalogId` adds an app of the Catalog through the same checks as any other Connection, and returns the next step for the user (a sign-in link, a key page, or a Connect Link).

Agents without manage rights receive a narrower `loop__save` (Memory notes and owner-approved connection/skill additions, or none).

### Startup Capability Map & Memory Index (`instructions`)

On `initialize`, Loop builds a compact **Capability Map** (up to 760 characters, honoring the agent's Profile, Job Defaults, and Mount/Yield rules; previewable via `GET /api/capability-map` or `loop capability-map`). When Memory is enabled for the workspace and the connecting agent (`mode` is `local` or `external`, and the agent has not toggled Memory off), Loop also appends a `<200`-line Markdown Memory index (owner-approved pins inline, remaining notes as one-line titles, sized to the client's byte budget) to MCP `instructions`. When Memory is off, nothing about Memory is injected and Memory is omitted from `tools/list`.

## Protocol Versions

Loop supports `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`.

- A `2026-07-28` client sends no `initialize`. Each request carries its version, capabilities, and client info in `params._meta` (`io.modelcontextprotocol/protocolVersion`, `.../clientCapabilities`, `.../clientInfo`). `server/discover` advertises what Loop offers.
- Older clients send `initialize`, receive an `Mcp-Session-Id`, and operate in that session.

The version of a request comes from `_meta` when present, otherwise from the `MCP-Protocol-Version` header.

### Version Mismatch (`-32022`)

An unsupported protocol version returns `UnsupportedProtocolVersionError` (`-32022`) with HTTP 400:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32022,
    "message": "Unsupported protocol version",
    "data": {
      "supported": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"],
      "requested": "1900-01-01"
    }
  }
}
```

In a JSON-RPC batch, only the mismatched item gets `-32022` and the HTTP status stays 200. `initialize` negotiates a supported version per the older specs.

### Results & Stable `tools/list`

For `2026-07-28`, every result carries `resultType` (`complete`, `input_required`, or `task`). Cacheable lists (`server/discover`, `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`, `skills/list`) include `ttlMs` and `cacheScope: "private"` (never shared across agents).

For the same granted tool set, `tools/list` always returns the same deterministic order: Loop's 4 tools first in fixed order, followed by any direct upstream tools sorted by UTF-16 code unit. Connections set to **Yield** for an agent are omitted from discovery while remaining callable by exact name.

### Request Headers

Loop validates standard Streamable HTTP headers against the JSON-RPC body when present (checked after authentication):

| Header | Must agree with |
| --- | --- |
| `MCP-Protocol-Version` | `_meta["io.modelcontextprotocol/protocolVersion"]` |
| `Mcp-Method` | `method` |
| `Mcp-Name` | `params.name` (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`) |
| `traceparent`, `tracestate` | Trace context (see `docs/observability.md`) |

A mismatch returns `-32020` (`HeaderMismatch`) with HTTP 400. `stdio.mjs` populates these headers automatically from each forwarded request body.

## `subscriptions/listen`

Clients subscribe to server notifications with one long-lived `POST /mcp` (`Accept: text/event-stream`):

```json
{
  "jsonrpc": "2.0",
  "id": "sub-1",
  "method": "subscriptions/listen",
  "params": { "notifications": { "toolsListChanged": true, "promptsListChanged": true } }
}
```

1. Loop emits `notifications/subscriptions/acknowledged` with the honored filter subset.
2. Loop streams matching notifications tagged with `_meta["io.modelcontextprotocol/subscriptionId"]`.
3. On shutdown, Loop ends with `{ "resultType": "complete" }`.

| Filter key | Supported |
| --- | --- |
| `toolsListChanged`, `promptsListChanged`, `resourcesListChanged` | Yes (selected-action agents receive only `toolsListChanged`). |
| `taskIds` | Yes, for the caller's own MCP task handles (`notifications/tasks`). |
| `resourceSubscriptions` | No (`notifications/resources/updated` is not emitted). |

Each caller may hold up to 32 open streams. Every heartbeat re-checks the agent's key and closes the stream immediately if the agent was disabled or revoked.

## MCP Tasks: Waiting on Approvals & Sign-Ins

`loop__run` can pause on two human-only waits: an **Approval** (`Ask` / `Guard`) or an upstream **Sign-in**. For clients that declare MCP Task support, Loop immediately returns a task handle, waits for the owner's decision, executes the call once resolved, and holds the result for pickup.

| Client | Opt-in mechanism | Response shape |
| --- | --- | --- |
| `2026-07-28` | Declares `io.modelcontextprotocol/tasks` in `_meta` capabilities. | `{ "resultType": "task", "taskId", "status", "ttlMs", "pollIntervalMs", ... }` |
| `2025-11-25` | Passes `params.task` on `tools/call`. | `{ "task": { "taskId", "status", "ttl", "pollInterval", ... } }` |

Clients without MCP Tasks receive the standard `approval_required` or `signInUrl` response (`waitForApproval: true` caps at 50s per call, then retries with `approvalId`). Only a single `loop__run` call can become an MCP task, and only when Loop itself originates the wait — upstream tool text can never start a task.

| Method | Purpose |
| --- | --- |
| `tasks/get` | Current state (`input_required` with URL-mode `inputRequests`, `working`, `completed` with `result`, `failed` with `error`, or `cancelled`). |
| `tasks/update` | Client acknowledges the user saw the URL (never approves the action; approval happens on the Loop page). |
| `tasks/cancel` | Cancels the wait; the call does not execute. |
| `tasks/list` | Caller's open/recent MCP tasks, newest first. |
| `tasks/result` | (`2025-11-25`) Waits for completion and returns the final tool result. |

Rules:
- Tasks belong strictly to the agent key that created them (other callers receive `-32602`).
- Task payloads never expose call arguments.
- Before executing after a wait, Loop re-checks the agent's live access; disabled/removed agents fail with `-32003`.
- Limit: 100 open tasks per agent (TTL matches the approval window: 30 minutes for sign-in, up to 24 hours for approvals). Tasks live in process memory; after a restart, re-call with the existing `approvalId`.

## MCP Events: Approval Notifications

With the `io.modelcontextprotocol/events` extension, agents receive approval lifecycle notifications without polling:

| Event | When emitted | Who receives it |
| --- | --- | --- |
| `approval.requested` | A call pauses for owner approval. | The requesting agent and agents with workspace manage rights. |
| `approval.decided` | The owner approves or denies, or the request expires. | The same. |

| Method | Purpose |
| --- | --- |
| `events/list` | Event types available to this caller. |
| `events/poll` | Events after a cursor (`{ events, cursor, truncated, hasMore, nextPollMs }`). |
| `events/stream` | Push SSE stream (`notifications/events/active`, `notifications/events/event`, `notifications/events/heartbeat`). |
| `events/subscribe` / `events/unsubscribe` | Not offered (`-32026`). |

Event payloads carry only IDs, titles, statuses, and Loop links — never call arguments or secret details. Streams re-verify the agent's live access at every delivery and heartbeat, terminating with `notifications/events/terminated` (`-32024`) if access is revoked. The in-memory ring holds 1,000 events; stale cursors return `truncated: true` and a fresh cursor.

## Limits

- MCP task handles, the event ring, and subscription streams are held in process memory; multi-instance deployments require sticky routing for open tasks and streams.
- The REST bridge and legacy SSE bridge serve `tasks/*` and `events/poll`, not streaming endpoints.
