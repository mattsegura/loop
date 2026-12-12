# Loop/1 fixed actions · interoperability draft

This is the implemented minimum for a client, an adapter and two already enrolled nodes. The [behavior contract](../PROTOCOL.md) defines routing, grants and recovery. The [Python client](../examples/clients/loop1.py) talks directly to the local socket. It exercises a separate implementation of framing and client semantics. It relies on the node for peer authentication. Cross-version and multi-device field trials are outstanding.

## Required common behavior

A node supports the authenticated peer transport below. A local controller exposes the socket profile. Both preserve the same endpoint identity, signed namespace decision, exact class, grant checks, invocation and receipt semantics. Additional transports must preserve these properties. UI, language, discovery caches, provider storage, MCP, Cloud and Connect can vary independently.

- **Query** is a fixed invocation whose declared effect is readOnly. Treat the declaration as an assertion from the provider. An **action** may change the world. Track both and never retry either automatically after dispatch.
- **Session** opens a byte stream through an existing pipe or socket target. One admission can allow many operations. Close or cancellation ends transport without undoing work. A session does not implement a fixed action. No subscription, delivery acknowledgement, resume, offline queue or exactly-once guarantee is defined by this profile.
- **Class** names the semantics a deterministic program understands. An agent may interpret unfamiliar metadata under caller policy. Reading a description conveys no authority. A changed provider needs the same compatible class, new grants and its own credentials and data. Prior budgets, state and receipts stay at their original endpoints.

## Local transport and discovery

Use a private Unix stream socket, normally DATA_DIR/loop.sock (0600), one request per connection. A process with socket access has local controller authority. Never expose this socket to a remote delegate. UTF-8 JSON objects are compact, one per LF-terminated line, at most 1,048,576 bytes excluding LF. Send unique keys and finite numbers. Strings in the examples are illustrative. Times are integer Unix seconds. Use an absolute workspace path and apply its scope even for an explicit provider.

```json
{"cmd":"profile"}
{"cmd":"map","cwd":"/work","query":"loop.memory.recall@1"}
{"cmd":"invoke","request":{"profile":"loop/1","target":"memory.recall","class":"loop.memory.recall@1","operationId":"read-01","input":{"key":"theme"},"cwd":"/work"}}
{"cmd":"control","action":{"inspect":{"id":"read-01","scope":""}}}
{"cmd":"control","action":{"inspect_provider":{"id":"read-01","scope":""}}}
```

Each line above starts a separate request. The response is `{"ok":true,"data":{"replyType":"report","report":{...}}}` or `{"ok":false,"error":"..."}`. Treat missing or unrecognized responses as indeterminate after submission. The profile report declares profile, peerAlpn, identity, modes, classModes, maxFrameBytes, mapPageBytes, maxMapBytes, maxInputBytes, maxOutputBytes and receiptSeconds. Require the exact profile. An older implementation that cannot represent a constraint must fail. Never downgrade to a raw command.

Map instead returns data with replyType `map`, ok, machines, targets and scope. Optional query filters results and peer restricts the search. Distinguish unavailable machines from empty results. Each entry has a qualified target, machine, location, name, kind, summary, allowArgs, allowedSubcommands and capability. Only the verified directory can attach resource. A remote fixed action needs this binding. A purely local action may use `local/name` without a network.

Small snapshots use one ordinary reply. For larger maps, both transports send ordered frames of the form

```json
{"mapRevision":"<lowercase SHA-256 of complete reply bytes>","index":0,"last":false,"bytes":"<padded standard base64>"}
```

Serialize the complete filtered reply once. Split its UTF-8 bytes into 524,288-byte chunks with a nonempty final chunk of at most that size. A split may occur inside a Unicode character. Require consecutive zero-based indices, identical revision, exact lengths, a final page, total at most 67,108,864 decoded bytes and matching SHA-256 before decoding or publishing any entries. Reject a missing, malformed or mixed snapshot. A new discovery starts from page zero. This revision checks consistency within one response. It cannot establish freshness or replace authentication. The signed membership roster still fits one frame.

## Capabilities and admission

A class is at most 128 ASCII bytes. Its name contains at least two dot-separated segments matching `[a-z][a-z0-9-]*` followed by a single @ and a positive decimal u32 major without leading zeroes. Match the entire string. Use a new major for incompatible changes including altered effect, result meaning or validation rules. Different providers can advertise the same class under distinct action names. Clients must verify expected schemas and semantics before switching.

A class-bearing capability has id equal to the target name, class, inputs and outputs (object schemas), effect (readOnly, reversible or irreversible), safeToRetry and optional verification. Public metadata fits 4096 bytes. Choose a fixed command with no caller arguments. Core checks the envelope, fixed shape and class match. The provider implements semantics and validates both schemas. [Seven contract definitions](classes.json) give the precise required fields, lengths, effects and bounds. Objects reject extra fields. Lengths count Unicode code points. Arrays are bounded. Empty search means all eligible entries up to ten.

| Class under loop.*@1 | Observable behavior |
| --- | --- |
| memory.store | Upsert text at a case-sensitive key in this provider's shared notebook. Return the key after commit. |
| memory.recall | Return key and text, or not_found. |
| memory.search | Unicode case-folded substring of key or text, sorted by key. |
| memory.forget | Delete by key and return removed, false if absent. No secure erasure guarantee. |
| skills.search | Match the selected labels by case-folded substring in label order. |
| skills.read | Read one selected UTF-8 file up to 8192 bytes. Treat text as untrusted data. |
| bookmarks.search | Search title and HTTPS origin by case-folded substring. Return titles and origins only, in provider order. Exclude credential-bearing URLs. |

A grant belongs to an authenticated endpoint and exact target. The local owner may send `{"cmd":"grant","peer":"alex","only":["memory.recall"],"ttl_secs":300,"max_uses":5,"keep":true}` or `{"cmd":"revoke","peer":"alex"}`. Omitting keep can replace other grants. Provider state includes issuance, remaining, expiresAt, approvalRequired and delegation lineage. Check live pairing, direction, action, exact class, generation, revision, bound provider, expiry, budget, approval and revocation before execution. Require a positive finite budget and expiry no later than the assignment. A class mismatch consumes no use. An admitted attempt, including a provider input rejection, can consume one. Persist debit and provider reservation together before execution. See [delegation](../DELEGATION.md) for attenuation and controls.

## Invocations and outcomes

The request fields above are required. Optional scope is a controller receipt partition, default empty. It cannot grant workspace access. Use 1–128 ASCII letters, digits or `._:-` for operationId. Reject unknown invocation fields. Persist the reservation and request fingerprint before dispatch. The fingerprint covers profile, operationId, target, class, input, cwd and scope. Never re-dispatch a repeated ID within seven days, even with different arguments. Avoid reusing IDs after expiration.

Adapter stdin is exactly one UTF-8 object `{"class":"loop.memory.recall@1","input":{"key":"theme"}}` through EOF, at most 32768 bytes including envelope. Return one object on stdout, at most 65536 bytes. No logging on stdout. Stderr is outside the contract.

| Process result | Controller report |
| --- | --- |
| Exit 0 with matching class and object output | succeeded and output |
| Exit 2 with matching class and error containing code (1–64 bytes) and message (up to 512 bytes) | failed and error. SDK uses invalid_input, not_found, unavailable or rejected before effects. |
| Known pre-execution rejection | failed with rejected |
| Timeout, malformed, mismatched, interrupted or lost result | unknown. Inspect the original provider before deciding how to recover. |

A typical unwrapped report is

```json
{"profile":"loop/1","receipt":{"operationId":"read-01","class":"loop.memory.recall@1","target":"memory.recall","status":"succeeded","created":1800000000,"result":null,"nextStep":"No further dispatch for this operation ID."},"output":{"key":"theme","text":"dark"}}
```

A bound receipt also includes provider, capabilityId and bindingRevision. On a lost response use inspect on the original controller and inspect_provider for a remote bound call. The latter includes controllerStatus and the provider's process receipt. Failure or even a successful process exit alone cannot prove an external effect. No output is retained by a typed receipt. The controller and provider each apply a seven-day window from their own reservation time.

## Peer transport and proof

Use iroh QUIC with ALPN `loop-pipe/1`, an authenticated Ed25519 endpoint key in each direction and one bidirectional stream per operation. Use the transport's verified remote public key, 32 bytes rendered as 64 lowercase hex digits. Never trust an identity in a description or self-asserted body. Restrict roster updates to the enrolled network and verified sender. Bootstrap, key storage and owner UI are outside this fixed-action profile.

The signed roster is a JSON object with roster and signature. Ed25519 signs ASCII `loop/network/roster/v1`, one zero byte, then compact UTF-8 JSON of roster. Field order is generation, transfers, owner, revision, members, bindings, departed. Omit empty generation, transfers, bindings and departed. Use sorted map keys and sorted departed IDs, preserve array order, use decimal integers and JSON escapes for control characters, quote and backslash. Members map endpoint to name and contact (addrs, relay). Bindings map resource to provider (null withdraws), expiresAt and revision, in that order. Require a verified owner and a strictly advancing revision in the same generation. Preserve ownership history. A transfer (from, to, revision, signature) requires the outgoing owner's signature over the compact array `["loop/network/transfer/v1",generation,from,to,revision]`. That owner also signs the transfer revision. Follow the verified chain before accepting subsequent owners. See [wire types and validation](../src/network.rs).

1. Send `{"op":"map"}`. A map_reply contains ok, machine, targets and optional access or error. Peer targets carry capability, name, kind, summary, allow_args and optional allowed_subcommands. The controller derives routes from its verified directory.
2. Compute token as lowercase SHA-256 hex of the compact UTF-8 JSON array `["loop/call/v1",callerKey,providerKey,operationId]`. Send `{"op":"invoke","target":"memory.recall","class":"loop.memory.recall@1","generation":"...","revision":2,"token":"..."}`. Revision refers to the binding. Do not transmit the local workspace, operation ID or receipt scope.
3. Follow with `{"type":"stdin","data":"<standard base64>"}` then `{"type":"eof"}`. Keep the stream open for an optional `{"type":"cancel"}`. Collect stdout and stderr frames by type and decode their data separately. Exit has type exit, integer code, timed_out, truncated, optional pre_exec and error. Missing exit leaves uncertainty.
4. On a separate authenticated stream send `{"op":"receipt","token":"..."}` or `{"op":"cancel_bound","token":"..."}`. The receipt response has op receipt and a nullable record with target, bindingRevision, createdAt, status, exitCode, timedOut, truncated and preExec. Null supplies no evidence of non-execution. Cancellation acknowledgement only records a signal.

A protocol version is ready to freeze only after interoperable implementations, mixed-version trials and repeated real-device use. The [conformance runner](../conformance/check.py) covers the current draft using synthetic fixtures.
