# Observability: traces, metrics, and product analytics

Loop gives an operator three views of the gateway. They are independent: you can use one, any combination, or none.

| View | What it is | Where |
| --- | --- | --- |
| Metrics | Counters and timings for Prometheus | `GET /metrics` (`lib/metrics.mjs`) |
| Traces | One OpenTelemetry span for each MCP call | OTLP/HTTP JSON to an endpoint that you set (`lib/otel.mjs`) |
| Product analytics | Pseudonymized funnel, usage, and diagnostic events | PostHog server batcher (`lib/posthog.mjs`) and first-party `/ph/*` proxy (`lib/app/posthog-proxy.mjs`) |

Tracing and product analytics are off until you configure them. Neither changes metrics.

## Traces

For each JSON-RPC request that Loop serves on its MCP transports (`POST /mcp`, the stdio bridge, the SSE and REST
bridges), Loop makes one span and sends it to an OTLP/HTTP endpoint as JSON. A notification makes no span. A batch
makes one span for each request in it.

The exporter is a small module with no OpenTelemetry package. It keeps spans in a queue in memory, sends them in
batches (at most 256 spans, at least every 5 seconds, and when Loop stops), and never blocks a call. When the
endpoint is down, Loop drops the oldest spans (the queue holds 2,048) and writes at most one warning each minute.

### Send traces to a self-hosted Langfuse

Langfuse takes OTLP traces at `/api/public/otel/v1/traces`, with the public key and the secret key of a project as
HTTP Basic auth. Set these three variables and restart Loop:

```sh
LANGFUSE_BASE_URL=https://langfuse.internal.example   # the address of your Langfuse
LANGFUSE_PUBLIC_KEY=pk-lf-...
LANGFUSE_SECRET_KEY=sk-lf-...
```

Loop then sends to `https://langfuse.internal.example/api/public/otel/v1/traces` with
`Authorization: Basic base64(public:secret)`.

Any other OTLP/HTTP collector works the same way with the standard variables:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318     # Loop adds /v1/traces
OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<token>
```

### Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `LOOP_OTEL_TRACES_ENDPOINT` | (unset) | The full URL of the OTLP/HTTP traces endpoint. It comes before all the other endpoint variables. |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | (unset) | The standard name for the full URL of the traces endpoint. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | (unset) | The standard base URL of a collector. Loop adds `/v1/traces`. |
| `LANGFUSE_BASE_URL` | (unset) | The address of a Langfuse. Loop adds `/api/public/otel/v1/traces`. |
| `LANGFUSE_HOST` | (unset) | The older Langfuse name for `LANGFUSE_BASE_URL`. |
| `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY` | (unset) | Together they make the `Authorization: Basic` header, unless a header variable already sets `Authorization`. |
| `OTEL_EXPORTER_OTLP_HEADERS` | (unset) | Extra request headers, as `key=value,key2=value2` (values can be URL-encoded). |
| `OTEL_EXPORTER_OTLP_TRACES_HEADERS` | (unset) | The same, for traces only. It comes after `OTEL_EXPORTER_OTLP_HEADERS`. |
| `LOOP_OTEL_HEADERS` | (unset) | The same, for Loop only. It comes last. |
| `OTEL_SERVICE_NAME` | `loop` | The `service.name` of the resource. |
| `LOOP_OTEL_SAMPLE_RATIO` | `1` | The part of the calls that Loop traces when the caller sent no trace context (`0` to `1`). |
| `OTEL_SDK_DISABLED` | (unset) | `true` turns tracing off, whatever else is set. |

The order of the endpoint variables is: `LOOP_OTEL_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`,
`OTEL_EXPORTER_OTLP_ENDPOINT`, `LANGFUSE_BASE_URL`, `LANGFUSE_HOST`. The endpoint must be an `http` or `https` URL.
Keep the keys in the secret store of your deployment, not in a file in the repository.

### Trace context

Loop reads the W3C Trace Context of the caller and makes its span a child of the span of the caller:

1. `params._meta.traceparent` (and `tracestate`) of the request body, as MCP 2026-07-28 says.
2. Otherwise the `traceparent` (and `tracestate`) HTTP header of the request.

An invalid `traceparent` is ignored, as the W3C specification says: the span then starts a trace of its own. When
the caller sent a context, Loop takes the sampling decision of the caller (the `sampled` flag) and ignores
`LOOP_OTEL_SAMPLE_RATIO`. The stdio bridge (`stdio.mjs`) copies `_meta.traceparent` to the HTTP header.

Loop does not send the trace context to the upstream MCP servers yet.

### What a span holds

The span kind is `SERVER`. The name is the method, with the tool or prompt name after it for `tools/call` and
`prompts/get` (for example `tools/call loop__run`). The attribute names follow the OpenTelemetry semantic
conventions for MCP.

| Attribute | Value |
| --- | --- |
| `mcp.method.name` | The JSON-RPC method, for example `tools/call`. |
| `mcp.session.id` | The `Mcp-Session-Id` of the call, when it has one. |
| `mcp.protocol.version` | The protocol version of the request (`_meta` or the `MCP-Protocol-Version` header). Only a value with the form of a version. |
| `jsonrpc.request.id` | The JSON-RPC id of the request, as a string. |
| `gen_ai.operation.name` | `execute_tool`, for `tools/call`. |
| `gen_ai.tool.name` | The name of the tool that the client called, for example `loop__run`. |
| `gen_ai.prompt.name` | The name of the prompt, for `prompts/get`. |
| `error.type` | The JSON-RPC error code (for example `-32022`), `tool_error` for a result with `isError: true`, or `_OTHER`. |
| `rpc.response.status_code` | The JSON-RPC error code, when the answer is an error. |
| `network.transport` | `tcp`, or `pipe` for the stdio bridge. |
| `network.protocol.name` | `http`, when the transport is not stdio. |
| `loop.transport` | `http`, `stdio`, `sse` or `bridge`. |
| `loop.agent.id` | The id of the agent whose key made the call. |
| `loop.workspace.id` | The id of the workspace. |
| `loop.result.type` | The `resultType` of the result, and only when it is `complete`, `task` or `input_required`. |
| `loop.tool.is_error` | `true` when the tool result has `isError: true`. |
| `loop.batch.index` | The position of the request in a JSON-RPC batch (not on the first). |

The status of the span is `ERROR` for a JSON-RPC error and for a tool result with `isError: true`.

### What a span never holds

A span never holds the arguments of a call, its result, an error message, a key, a token or a header value.

This is a rule of the code, not only of this page. `McpSpan.set` takes only the attributes of the fixed list
`SPAN_ATTRIBUTES` in `lib/otel.mjs`, each with one type, and drops all others. From an answer, Loop reads only the
error code, the `isError` flag and the `resultType`. The result of an upstream tool is text of a server that Loop
does not trust, so a `resultType` goes in a span only when it is one of the three values of the specification.
Loop adds no span events, so no exception text leaves Loop.
A call through `loop__run` shows `loop__run` as its tool name: the upstream tool is an argument, so it is not in
the span. `test/otel.test.mjs` checks all of this on the bytes that leave Loop.

To add an attribute, add it to `SPAN_ATTRIBUTES` and to the table above. Do not add one that can hold content of a
call.

## Metrics

`GET /metrics` gives the counters of the gateway as JSON, or in the Prometheus text format with
`?format=prometheus` or `Accept: text/plain`. The owner or the metrics token can read it. Tracing does not change
these metrics, their names or their access rules.

## Product analytics (PostHog)

Loop supports PostHog in both hosted Loop Cloud and Local Loop for activation funnels, retention, MCP tool usage, and gateway diagnostics. PostHog stays off when `LOOP_POSTHOG_KEY` or `LOOP_POSTHOG_HOST` is unset, during test runs, or when `LOOP_POSTHOG_DISABLED=true` or `DO_NOT_TRACK=1` is set.

The server exporter (`lib/posthog.mjs`) uses zero third-party packages, queues events in memory (at most 2,048), batches `POST /batch/` calls (at most 100 events, every 5 seconds, and on shutdown), and aggregates high-volume MCP/recall/search calls into 5-minute rollups so active agents do not flood ingestion. Every server event tags `hosted: true` or `hosted: false` so you can split Loop Cloud and Local Loop in PostHog.

For browser pages when enabled, Loop injects `<meta name="loop-posthog">` and `/analytics.js` into public and dashboard HTML responses (excluding `inspector.html`) and proxies `/ph/*` through `lib/app/posthog-proxy.mjs` to the configured PostHog host. The browser loader keeps one anonymous ID in `localStorage` (zero cookies), enables autocapture, rage/dead clicks, Core Web Vitals, scrubbed error tracking, and masked session replay (`maskAllInputs: true`, `recordHeaders: false`, `recordBody: false`), blocks all Vault, password, payment card, and credential DOM surfaces with `ph-no-record` and `ph-no-capture`, drops all events on Vault routes (`#vault`, `/vault/intake`, `#settings?tab=vault`), scrubs secret query/hash parameters, and honors Do Not Track.

### Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `LOOP_POSTHOG_KEY` | (unset) | PostHog project API key (`phc_...`). Also accepts `POSTHOG_PROJECT_API_KEY`, `POSTHOG_API_KEY`, or `POSTHOG_KEY`. |
| `LOOP_POSTHOG_HOST` | (unset) | PostHog origin URL (for example `https://us.i.posthog.com`, `https://eu.i.posthog.com`, or a self-hosted PostHog URL). Also accepts `POSTHOG_HOST`. |
| `LOOP_POSTHOG_ASSETS_HOST` | derived | Static JS assets origin for `/ph/static/*`. Derived automatically for US/EU PostHog Cloud (`us-assets.i.posthog.com` / `eu-assets.i.posthog.com`) and defaults to `LOOP_POSTHOG_HOST` for self-hosted instances. Also accepts `POSTHOG_ASSETS_HOST`. |
| `LOOP_POSTHOG_ID_SALT` | (empty) | Optional server-side salt mixed into the one-way SHA-256 `analyticsId` (`ws_<32hex>`) and group IDs. Keep it stable once set. |
| `LOOP_POSTHOG_DISABLED` | (unset) | `true` or `1` turns PostHog off even when keys are present. `DO_NOT_TRACK=1` also turns it off. |
| `LOOP_POSTHOG_BROWSER_DISABLED` | (unset) | `true` keeps server-side events on while disabling `/ph/*` proxy and browser `<meta>` injection. |

### What PostHog events hold and never hold

- **Identity**: `distinct_id` is a deterministic one-way SHA-256 hash of `workspaceId` (`ws_<32hex>`) on hosted Loop, or of a random anonymous `<dataDir>/analytics-id` file on Local Loop, returned to signed-in browsers as `analyticsId` on `GET /api/auth/status`. PostHog never receives Clerk user IDs, Google profile fields, emails, names, hostnames, or raw `/w/<64hex>/mcp` URLs.
- **Strict allowlist**: `sanitizeProperties` in `lib/posthog.mjs` accepts only keys declared in `POSTHOG_PROPERTIES` with their exact primitive type and drops all other keys. `tool_name`, `upstream_tool`, and `connection_id` accept sanitized identifier names for both built-in `loop__*` and third-party MCP tools (blocking URLs, emails, and tokens).
- **Error codes only**: Server failures (`server_http_5xx`, `mcp_tool_error`, `mcp_upstream_tool_error`, `connection_sync_failed`) record coded enums (`classifyErrorCode`, `classifySyncError`), never raw `err.message`, stack traces, or upstream response text.
- **Zero Vault telemetry**: Vault endpoints (`/api/vault*`, `/vault/intake*`), Vault views, payment forms, Guard approval dialogs, and credential inputs are excluded from both server diagnostics and browser analytics/replay/autocapture.
- **Never sent**: Vault values, secret key names, card inputs, MCP tool arguments or results, memory/skill bodies, search queries, chat transcripts, cookies, or bearer tokens. `test/posthog.test.mjs` verifies this on the raw bytes sent to PostHog and through `/ph/*`.
