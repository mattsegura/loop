# Universal Requests

Loop uses one unified request protocol for both **capability requests** (targeting a specific published capability with validated inputs or access-only) and **open requests** (letting the recipient choose how to fulfill).

## Core principles

- **One wire protocol:** `list`, `submit`, `status`, and `cancel` cover both open requests and capability requests.
- **Direct fulfillment without a text-reply hurdle:** A recipient reviewing a waiting open request can:
  - Reply with manual text (grants no standing access),
  - Run any connected local scoped capability with owner-reviewed input and deliver the result (optionally offering or granting it in the same step),
  - Run a connected Cloud tool in the owner console and deliver the reviewed result (Core remains Cloud-agnostic; zero standing Cloud grant), or
  - Offer or grant a local scoped capability directly without sending a text reply first.
- **Explicit trust tiers:** Bounded requests and sharing support `scoped_action` capabilities—both plain fixed commands and structured versioned capabilities (`class` with JSON Schema inputs/outputs). Protocol streams (`pipe`, `tcp`, `unix`) and broad host access (`shell`, open-arg commands) stay excluded from casual bounded sharing.
- **Fail-closed safety:** Untrusted request text never auto-executes a tool, and a one-time fulfillment never creates a standing grant.

## CLI reference

```sh
# Opt in to accept open requests from a paired peer (off by default)
loop requests open PEER on

# Discover a peer's requestable capability offers (with schemas) and open-request status
loop requests list PEER

# Submit an open request
printf '%s' "Need today's build summary" | loop requests submit PEER req-01 --stdin

# Submit a targeted capability request (text stdin, JSON object stdin, or omit for access-only)
printf '%s' '{"env":"prod"}' | loop requests submit PEER/build OFFER req-02 --json-stdin
loop requests submit PEER/build OFFER req-03

# Check status or cancel (works for both open and capability requests)
loop requests status PEER req-01
loop requests status PEER/build req-02
loop requests cancel PEER req-01

# Owner review and fulfillment
loop requests inbox
loop requests review TICKET
printf '%s' 'Passed' | loop requests reply TICKET --stdin
printf '%s' '{"env":"prod"}' | loop requests fulfill TICKET build --json-stdin
loop requests share TICKET build 10 3600
loop requests once TICKET
loop requests approve TICKET 10 3600
loop requests decline TICKET

# Manage offers and active bounded grants
loop requests publish PEER TARGET
loop requests hide PEER TARGET
loop requests pause PEER TARGET
loop requests reduce PEER TARGET 3
loop requests resume PEER TARGET
loop requests revoke PEER TARGET
```

## MCP agents

- `loop_search({"requestable": true, "peer": "studio"})` lists offers (including `inputs` JSON schemas and `trustTier`) and `acceptsOpenRequests`.
- `loop_run({"target": "studio", "request": "submit", "operationId": "req-01", "input": "Need build summary"})` submits an open request.
- `loop_run({"target": "studio/build", "offer": "OFFER", "operationId": "req-02", "input": {"env": "prod"}})` submits a capability request (omit `input` for access-only).
- `loop_run({"target": "studio", "request": "cancel", "operationId": "req-01"})` cancels a waiting request.
- `loop_inspect({"type": "request", "target": "studio", "id": "req-01"})` checks status and any returned result, `sharedOffer`, or `sharedGrant`.
