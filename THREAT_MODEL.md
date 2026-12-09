# Threat model

Loop is an MCP gateway and credential vault that connects AI agents to tools, knowledge, and accounts. This document defines the security boundaries that Loop enforces in local mode and hosted mode (`LOOP_HOSTED=1`), and aligns with [SECURITY.md](./SECURITY.md).

## Trust actors

| Actor | Authentication | Trust boundary and privileges |
| --- | --- | --- |
| **Local Owner** | Local Loop password session on `127.0.0.1` | Controls the local Workspace, Vault, Connections, local `stdio` commands, approvals, and optional Loop Connect pairing. On a personal computer, the Local Owner is also the Operator. |
| **Hosted Account Owner** | Clerk session on a hosted Loop server | Controls one isolated personal Workspace (`user-workspaces/<64-hex-id>`), its Vault, remote HTTPS Connections, Profiles, Agents, People, Connect Links, and paired devices. Cannot run local `stdio` commands on a shared server. |
| **Agent** | Scoped bearer key (`loop_...`) or Loop OAuth 2.1 grant | Calls only the Connections, tools, Skills, and Memory allowed by its Profile, Connection/Skill grants, Mount/Yield rules, and management/Memory rights. Never reads Vault secret values, expands its own access, or bypasses approvals. |
| **Remote MCP Server** | Untrusted external upstream (MCP, SSE, REST, OpenAPI, or GraphQL) | Treated as untrusted even after the Owner adds it. May return hostile output, echo injected secrets, emit redirects to private networks, or serve tampered OAuth metadata. |
| **Unauthenticated Caller** | No valid Owner session, Agent key, or Device credential | Blocked from dashboard APIs, `/mcp`, and `/api/connect/*` device endpoints. Cross-site browser pages cannot drive local or hosted APIs. |

## Vault and secret redaction guarantees

- **Encryption at rest**: Loop encrypts Vault entries with AES-256-GCM (`aes-256-gcm`) and per-entry associated data (`loop:vault:v2:...`) using a 32-byte data encryption key (DEK). Operators can seal the DEK in `vault.dek` with an external 32-byte key-encryption key (`LOOP_VAULT_KEK` or `LOOP_VAULT_KEK_FILE`) or store the local key in the OS keychain.
- **Placeholder-only agent interface**: Agents see secret names and `{{vault:KEY}}` placeholders, never raw secret values. Loop substitutes values immediately before calling an upstream tool and blocks substitution for internal keys prefixed with `__` (such as `__loop_connect_token`, device Ed25519 keys, and OAuth tokens).
- **Sink binding (`allowedSinks`)**: Vault secrets bind to approved destination origins (`origin:...`). An Agent cannot route a secret to an unapproved host or connection.
- **Output redaction**: Before returning upstream tool results or errors to an Agent—and on both hops of a Loop Connect relay call—Loop masks every substituted secret with `••••`. Redaction covers raw strings, JSON-escaped, slash-escaped, Unicode-escaped, double-JSON-escaped, URL/form-encoded, and Base64/Base64url encodings.
- **Guard confirmation**: Guard approvals, step-up secret usage, revealing secret values, and taking any item off Guard or step-up require the signed-in Owner to confirm directly on the Loop web page for that single request. Chat messages, links, text replies, webhooks, and non-interactive relay calls cannot grant Guard approval or remove Guard protection.
- **Credential modes**: Loop enforces four credential ownership rules: Workspace (`org_shared`), Personal (`person_own`), Agent (`bot_dedicated`), and Step-up (`delegated_step_up`). Agents restricted from personal credentials (`noPersonalCredentials`) cannot use Personal (`person_own`) items. Legacy Connections still carrying pre-revamp row-rule metadata fail closed until updated.

## OAuth 2.1 and SSRF boundaries

- **Loop OAuth 2.1 Authorization Server**: Loop implements RFC 9728, RFC 8414, RFC 7591 Dynamic Client Registration, and Client ID Metadata Documents (CIMD) with mandatory PKCE `S256`, short-lived single-use authorization codes (5 minutes), redirect URI validation and count caps, and per-IP/per-client rate limits.
- **Refresh-token replay detection**: Refresh tokens rotate on use. Loop retains hashes of spent refresh tokens for 30 days and revokes the entire token family if a spent refresh token returns (RFC 9700 §4.14.2).
- **Upstream OAuth 2.1 client**: Loop refuses HTTPS-to-HTTP downgrades on authorization and token endpoints, deduplicates concurrent refreshes with a single-flight lock, and sends stored static client secrets only to the exact token endpoint they were registered with.
- **Hosted SSRF policy (default public HTTPS port 443 vs `LOOP_TRUSTED_MCP_ORIGINS`)**:
  - By default in hosted mode, Loop permits outbound personal Connections only to public HTTPS domains on port 443 (`parsePublicHttpsUrl`). Loop rejects non-443 ports, URL credentials, IP literals, single-label hostnames, and local or internal suffixes (`.local`, `.localhost`, `.internal`, `.lan`, `.home`, `.corp`, `.test`, `.arpa`, `.onion`).
  - When `LOOP_TRUSTED_MCP_ORIGINS` is set, Loop switches from default public HTTPS port 443 to an explicit allowlist of exact `https://host[:443]` origins (no paths, queries, or wildcards).
- **Fail-closed DNS and socket checks**: `createSafeFetch` uses direct HTTP/HTTPS agents (`keepAlive: false`) that ignore ambient proxy variables, resolves IPv4 addresses at socket connect time (`family: 4`, `autoSelectFamily: false`), and rejects any address in loopback, RFC 1918, CGNAT, link-local, documentation, multicast, or local host interface ranges (`assertPublicIPv4`). Loop also blocks requests to itself (`buildSelfIdentity`), enforces redirect policies, and caps upstream response bodies (`4 MiB` for personal upstreams).
- **Browser and DNS-rebinding guard**: Loop validates the `Host` header against loopback addresses and validated `LOOP_HUB_ALLOWED_HOSTS` entries, and blocks cross-site browser requests using `Origin` and `Sec-Fetch-Site`.

## Local device vs hosted workspace isolation

- **Tenant workspace separation**: Each hosted Clerk account receives a dedicated workspace directory (`user-workspaces/<64-hex-id>`) with separate Vault, Connection, Agent, Profile, Skill, Memory, and activity stores. One hosted account cannot access another account's data, tokens, or paired devices.
- **No remote code execution on shared hosts**: Hosted personal workspaces reject `stdio` Connections (`assertPersonalConnection`) and restrict outbound headers to approved credential/service headers or `{{vault:KEY}}` placeholders on API transports.
- **Owner-computer local program exception**: When one person runs hosted mode locally on a non-public loopback machine, Loop allows local `stdio` commands only when three independent checks succeed: (1) the server is not a public deployment (`!isPublicDeployment`), (2) the workspace matches the claimed local owner (`local-clerk-owner.json`), and (3) the current request came directly from that computer (`fromThisComputer`). Proxied requests, tunnels, and other accounts fail closed.
- **Standalone local default**: An unlinked Local Loop listens on loopback only, loads no Loop Connect token, and makes zero background cloud requests until the Owner explicitly pairs the computer.
- **PostHog analytics boundary**: Product analytics (`lib/posthog.mjs`) and the first-party `/ph/*` proxy (`lib/app/posthog-proxy.mjs`) stay disabled until `LOOP_POSTHOG_KEY` and `LOOP_POSTHOG_HOST` are configured, during test runs, or when `LOOP_POSTHOG_DISABLED=true` or `DO_NOT_TRACK=1` is set. When enabled, `/ph/*` sits behind `guardRequest` (same-origin enforcement), allowlists only public PostHog capture and static asset paths (returning `404` for `/api/*`, admin routes, and traversal), strips `Cookie`, `Authorization`, and `X-Loop-Token` inbound plus `Set-Cookie` outbound, pins the upstream origin strictly from operator configuration, blocks self-proxy loops via `buildSelfIdentity`, disables redirects, and rate-limits by client IP. Server events accept only the fixed `POSTHOG_PROPERTIES` allowlist and use salted one-way SHA-256 hashes of `workspaceId` (or a random anonymous local install ID) so Vault secrets, tool arguments and results, raw queries, and Google profile data never leave Loop.

## Loop Connect relay boundaries

- **Explicit pairing and hashed tokens**: Pairing uses single-use 8-character codes (`LP-XXXX-XXXX`, 10-minute TTL). Loop Cloud stores only the SHA-256 hash of each device token (`lpc_...`), while the local device stores the raw token inside its encrypted Vault (`__loop_connect_token`), never in `loop-connect.json` or status responses.
- **Per-device Ed25519 request signatures**: Each paired computer generates an Ed25519 keypair in its Vault and registers the public key on redeem. Every authenticated device request signs `METHOD\nPATH_AND_QUERY\nTIMESTAMP_MS` (`X-Loop-Device-Ts` and `X-Loop-Device-Sig`). Loop Cloud verifies the signature within a 5-minute clock-skew window (`DEVICE_SIG_WINDOW_MS`).
- **Single-use CallToken replay protection**: Loop Cloud mints short-lived (120-second default TTL) HMAC-SHA256 `CallToken` values bound to `kind`, `workspaceKey`, `deviceId`, `targetId`, and optional `version`, `sha256`, and `idempotencyKey`. Verification uses constant-time signature comparison (`timingSafeEqual`), enforces expiry and all bindings, and records consumed `jti` identifiers to reject replays (`409 REPLAYED_CALL_TOKEN`). Multi-replica deployments share `LOOP_CONNECT_SIGNING_SECRET`; distinct secrets fail closed.
- **Outbound TLS relay and device isolation**: Devices poll outbound over TLS and never require inbound localhost ports. Relay call IDs bind to one `deviceId`, preventing cross-device call hijacking. Local `stdio` Connections enforce three `remoteAccess` levels (`local_only`, `ask_approval`, `remote_auto`), defaulting sensitive or destructive tools to `local_only`. Optional Tailscale or Cloudflare Tunnels carry signed `CallToken` headers and fail closed when `requirePrivateTunnel` is enabled.
- **Step-up credential and remote approval rules**: Remote calls to `ask_approval` local tools fail closed unless explicitly approved by the Owner (`ownerApproved`). Step-up credentials (`delegated_step_up`) require the signed-in Owner's interactive Guard approval on the Loop web page for every use; text messages, links, webhooks, and non-interactive relay calls cannot grant step-up approval, and removing step-up protection requires the signed-in Owner on the Loop web page.

## Explicit out-of-scope items

Consistent with [SECURITY.md](./SECURITY.md), the following threats are out of scope:

- **Local OS-user compromise**: An Agent or person who already has shell access as the same OS user running a local Loop instance. Agent keys are not an OS sandbox against local code execution.
- **Server Operator or host root compromise**: The Operator of a hosted Loop server (or root on the host) controls process memory and Vault KEK/DEK access. Loop isolates Owners and Agents from one another, not from the host Operator.
- **Upstream service vulnerabilities**: Vulnerabilities inside remote MCP servers or third-party APIs themselves, unless Loop makes them reachable when they would otherwise be unreachable.
- **Missing hardening without demonstrated impact**: Defense-in-depth suggestions with no concrete security impact.

Report suspected security vulnerabilities privately through GitHub Security Advisories as described in [SECURITY.md](./SECURITY.md).
