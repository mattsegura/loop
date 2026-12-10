---
name: connect-tool
description: Add or repair any Loop Connection using one capability ladder: connected hubs (Composio, treg), apps of the Loop Catalog, remote MCP, OpenAPI/REST APIs, local stdio or CLI tools, multi-account labels, and offline computer recovery.
---

# Connect or Repair a Tool

When the user asks to connect an app, access an external service, or fix a broken integration, set it up directly with `loop__write` (or `loop__handoff` for friend accounts) instead of handing them manual dashboard steps. Ask for a quick yes first only before adding an unrequested service or a paid service. Never guess a server URL without verifying it from official docs first.

## Capability Ladder (Lowest Effort First)

1. **Check connected hubs and existing Connections first**
   - If the user asks you to add a certain app, start at step 2: the Catalog also shows if the app is here already.
   - For a job, call `loop__search({ type: "all", query: "<job or app>" })` and `loop__search({ type: "connections" })`.
   - If the app is already ready directly or inside a connected hub (**Composio** for 1,800+ SaaS apps, **treg** for 4,300+ live data/SEO/enrichment/media APIs), use it immediately. `loop__search` does not look inside every hub toolkit: find the app's tools there with the hub's own search tool via `loop__run`.

2. **App of the Loop Catalog**
   - The Catalog is the list of apps that Loop can add. `loop__search({ type: "catalog", query: "<app>" })` gives the `id` (or `addId` when an app comes through a single hub such as `treg`) of each app and shows which ones the user has. Without `query` it gives the whole list.
   - Save the `id` alone, with no `url` and no `headers`. Loop knows the address and starts the sign-in:
     ```js
     loop__write({ type: "connection", data: { catalogId: "linear" } })
     ```
   - For an app that the Catalog does not list, use `catalogId: "composio/<app>"` (for example `"composio/clickup"`). If Composio is not connected yet, add it first with `catalogId: "composio"`, so one sign-in unlocks that app and future apps.
   - For someone else's account, create a Connect Link with `loop__handoff`:
     ```js
     loop__handoff({ action: "connect_friend_account", catalogId: "linear", accountLabel: "Sam" })
     ```

3. **Remote MCP server (OAuth 2.1 or Vault bearer token)**
   - For an app that is not in the Catalog, prefer an official vendor-hosted OAuth 2.1 MCP server over a hub API-key form:
     ```js
     loop__write({ type: "connection", data: { name: "Acme", url: "https://mcp.acme.example/mcp" } })
     ```
   - For bearer-token servers, pass a Vault placeholder in `headers` (never a raw key):
     ```js
     loop__write({ type: "connection", data: {
       name: "Acme", url: "https://mcp.acme.example/mcp",
       headers: { Authorization: "Bearer {{vault:ACME_API_KEY}}" }
     } })
     ```
   - If `loop__write` rejects a URL for missing instant OAuth, fall back cleanly to a connected OAuth hub instead of asking the user to build a developer app.
   - When `loop__write` returns `signInUrl`, give the user one plain line with `signInUrl` on its own line.

4. **OpenAPI, GraphQL, or plain REST API with a Vault key**
   - When a service has no hosted MCP server, connect its HTTP API directly:
     - **OpenAPI** (creates one tool per operation):
       ```js
       loop__write({ type: "connection", data: {
         name: "Stripe", transport: "openapi",
         url: "https://api.stripe.com", specUrl: "https://.../openapi.json",
         headers: { Authorization: "Bearer {{vault:STRIPE_API_KEY}}" }
       } })
       ```
     - **GraphQL** (introspects schema into query/mutation tools):
       ```js
       loop__write({ type: "connection", data: {
         name: "Linear GraphQL", transport: "graphql",
         url: "https://api.linear.app/graphql",
         headers: { Authorization: "Bearer {{vault:LINEAR_API_KEY}}" }
       } })
       ```
     - **Plain REST** (exposes `rest_read`, `rest_write`, `rest_delete` pinned to that origin):
       ```js
       loop__write({ type: "connection", data: {
         name: "Internal API", transport: "rest",
         url: "https://api.example.com",
         headers: { Authorization: "Bearer {{vault:INTERNAL_API_KEY}}" }
       } })
       ```
   - If the key is not in the Vault yet, open a one-time `formUrl` first via `loop__handoff({ action: "capture_secret", secretType: "api_key", label })` (see `vault-and-approvals`).

5. **Local `stdio` MCP servers and `loop-cli-tool` CLIs (owner-added in Local Loop)**
   - For security, Loop blocks agents from creating or editing local `stdio` / shell commands over MCP (`loop__write` refuses `transport: "stdio"` and `command`).
   - To add a local `stdio` MCP server (`npx` / `uvx`) or wrap a local CLI with `loop-cli-tool`, direct the owner to add it in **Local Loop**, with the **+** button (get the exact link via `loop__handoff({ action: "owner_link", topic: "computers" })` or `topic: "home"`), or import an existing local MCP entry on **Local Loop** using `loop_host__discover` and `loop_host__import` (see `connect-computer`).
   - Once the owner adds a `loop-cli-tool` Connection, call its `run` tool through `loop__run` with an argument array (`arguments: { args: ["sandbox", "list", "--json"] }`) so Vault secrets stay out of the shell.

6. **Repair loop for broken Connections**
   - Inspect live state first: `loop__inspect({ type: "connection", id })`. For everything that waits for the user (sign-ins, keys, approvals, continuations), call `loop__search({ type: "status" })`.
   - **Paused with `continuationId`:** share the returned `signInUrl` or `updateKeyUrl`, then call `loop__resume({ continuationId })` once the user finishes.
   - **Expired OAuth (`signInUrl` without a continuation):** share `signInUrl`, then sync with `loop__write({ type: "connection", action: "sync", id, data: { waitForSignIn: true } })` (50s cap per call).
   - **Rejected API key (`updateKeyUrl`):** share `updateKeyUrl` (never ask for the key in chat), then resume or sync once updated.
   - **Stale or missing tools:** run `loop__write({ type: "connection", action: "sync", id })` and search again.
   - **Verify before retrying writes:** after recovery, run one small read call on the intended account to confirm it works. Never blindly repeat an uncertain write.

## Multi-Account Labels

- A single service can have multiple Accounts labeled by role, such as `Personal`, `Work`, or `Prod`, with one marked as `defaultAccount`.
- Check `loop__search({ type: "connections", query: "<service>" })` to confirm which labeled Account you are targeting, and pass `account: "Work"` on `loop__run` when targeting a non-default Account.
- Pass a unique `operationId` on upstream writes and reuse it only when retrying the exact same operation (for example after approval) so writes never duplicate.
- When delegating via Connect Link (`loop__handoff({ action: "connect_friend_account", connectionId, accountLabel: "Work" })`), include `accountLabel` (and pass `accountLabel` in `loop__run({ signIn: { url, app, accountLabel } })` for manual non-hub sign-in wrapping) so accounts never collide.

## Offline Computer Recovery

- Local `stdio` and CLI Connections run on a paired computer through **Loop Connect** relay.
- If a call reports that the paired computer is offline, follow the `nextStep` in Loop's response: tell the user plainly which computer is offline, ask them to bring Loop online there (or offer a ready Cloud alternative if one exists), and never claim the tool ran.
