---
name: connect-tool
description: Add or repair any Loop Connection using one capability ladder: connected hubs (Composio, treg), remote MCP, OpenAPI/REST APIs, local stdio or CLI tools, multi-account labels, and offline computer recovery.
---

# Connect or Repair a Tool

When the user asks to connect an app, access an external service, or fix a broken integration, set it up directly with `loop__save` instead of handing them manual dashboard steps. Ask for a quick yes first only before adding an unrequested service, a paid service, or a local command. Never guess a server URL without verifying it from official docs first.

## Capability Ladder (Lowest Effort First)

1. **Check connected hubs and existing Connections first**
   - Call `loop__search({ type: "all", query: "<job or app>" })` and `loop__search({ type: "connections" })`.
   - If the app is already ready directly or inside a connected hub (**Composio** for 1,500+ SaaS apps, **treg** for live data/SEO/enrichment/media), search its catalog tool via `loop__run` and use it immediately.
   - If the app has no direct one-click OAuth server and no hub is connected yet, connect a verified OAuth hub (for example Composio at `https://connect.composio.dev/mcp`) so one sign-in unlocks that app and future apps.

2. **Remote MCP server (OAuth 2.1 or Vault bearer token)**
   - Prefer an official vendor-hosted OAuth 2.1 MCP server over a hub API-key form:
     ```js
     loop__save({ type: "connection", data: { name: "Linear", url: "https://mcp.linear.app/mcp" } })
     ```
   - For bearer-token servers, pass a Vault placeholder in `headers` (never a raw key):
     ```js
     loop__save({ type: "connection", data: {
       name: "Acme", url: "https://mcp.acme.example/mcp",
       headers: { Authorization: "Bearer {{vault:ACME_API_KEY}}" }
     } })
     ```
   - If `loop__save` rejects a URL for missing instant OAuth, fall back cleanly to a connected OAuth hub instead of asking the user to build a developer app.
   - When `loop__save` returns `signInUrl`, give the user one plain line with `signInUrl` on its own line.

3. **OpenAPI, GraphQL, or plain REST API with a Vault key**
   - When a service has no hosted MCP server, connect its HTTP API directly:
     - **OpenAPI** (creates one tool per operation):
       ```js
       loop__save({ type: "connection", data: {
         name: "Stripe", transport: "openapi",
         url: "https://api.stripe.com", specUrl: "https://.../openapi.json",
         headers: { Authorization: "Bearer {{vault:STRIPE_API_KEY}}" }
       } })
       ```
     - **GraphQL** (introspects schema into query/mutation tools):
       ```js
       loop__save({ type: "connection", data: {
         name: "Linear GraphQL", transport: "graphql",
         url: "https://api.linear.app/graphql",
         headers: { Authorization: "Bearer {{vault:LINEAR_API_KEY}}" }
       } })
       ```
     - **Plain REST** (exposes `rest_read`, `rest_write`, `rest_delete` pinned to that origin):
       ```js
       loop__save({ type: "connection", data: {
         name: "Internal API", transport: "rest",
         url: "https://api.example.com",
         headers: { Authorization: "Bearer {{vault:INTERNAL_API_KEY}}" }
       } })
       ```
   - If the key is not in the Vault yet, open a one-time `formUrl` first (see `vault-and-approvals`).

4. **Local `stdio` MCP server or `loop-cli-tool` CLI (owner's machine only)**
   - For a trusted local MCP package (`npx` / `uvx`), save with `transport: "stdio"`, `command`, `args`, and Vault `env`.
   - For any command-line program that needs a secret, wrap it with `loop-cli-tool` so keys stay in the Vault and never enter a shell:
     ```js
     loop__save({ type: "connection", data: {
       name: "Acme CLI", transport: "stdio", command: "loop-cli-tool",
       args: ["--program", "acme", "--allow", "sandbox list", "--allow", "sandbox create"],
       env: { ACME_API_KEY: "{{vault:ACME_API_KEY}}" }
     } })
     ```
   - Pass the real binary to `--program` (never `bash`, `sh`, or `node`), restrict subcommands with `--allow "<words>"`, and call its single `run` tool with an argument array (`arguments: { args: ["sandbox", "list", "--json"] }`). Owner approval is required whenever a local command, its arguments, or its keys change.

5. **Repair loop for broken Connections**
   - Inspect live state first: `loop__inspect({ type: "connection", id })`.
   - **Expired OAuth (`signInUrl`):** share `signInUrl`, then wait with `loop__save({ type: "connection", action: "sync", id, data: { waitForSignIn: true } })` (50s cap per call).
   - **Rejected API key (`updateKeyUrl`):** share `updateKeyUrl` (never ask for the key in chat), then wait with `action: "sync"` and `waitForSignIn: true`.
   - **Stale or missing tools:** run `loop__save({ type: "connection", action: "sync", id })` and search again.
   - **Verify before retrying writes:** after recovery, run one small read call on the intended account to confirm it works. Never blindly repeat an uncertain write.

## Multi-Account Labels

- A single service can have multiple Accounts labeled by role, such as `Personal`, `Work`, or `Prod`, with one marked as `defaultAccount`.
- Check `loop__search({ type: "connections", query: "<service>" })` to confirm which labeled Account you are targeting, and pass `account: "Work"` on `loop__run` when targeting a non-default Account.
- Pass a unique `operationId` on upstream writes and reuse it only when retrying the exact same operation (for example after approval) so writes never duplicate.
- When initiating a new sign-in or delegating via Connect Link (`loop__save({ type: "connection", action: "invite", id, data: { accountLabel: "Work" } })`), include `accountLabel` (and pass `accountLabel` in `loop__run({ signIn: { url, app, accountLabel } })`) so accounts never collide.

## Offline Computer Recovery

- Local `stdio` and CLI Connections run on a paired computer through **Loop Connect** relay.
- If a call reports that the paired computer is offline, follow the `nextStep` in Loop's response: tell the user plainly which computer is offline, ask them to bring Loop online there (or offer a ready Cloud alternative if one exists), and never claim the tool ran.
