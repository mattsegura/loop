# Loop protocol contract (draft)

A resource owner decides which identities can use a resource, how they may use it and when that access ends. Two nodes can exchange roles on the next call. A controller is the node coordinating one invocation. A provider is the node responsible for admitting that invocation and performing the work.

This draft defines behavior across clients. The operation names below describe intent. Existing local and peer messages retain their encodings in [protocol.rs](src/protocol.rs). A local client can request owner actions through its own node. Speaking the peer protocol confers no owner privileges.

The [Loop/1 interoperability draft](protocol/LOOP-1.md) specifies the common wire profile, peer proof, pages, versioned actions and independent client. The shared minimum covers identity, signed routing, capabilities, grants, invocations and receipts. Providers, storage and client interfaces remain independent.

## Six things a node must distinguish

| Primitive | Meaning |
| --- | --- |
| Identity | An authenticated node key. Names and short IDs help people select it. Resolve them before committing work. |
| Namespace binding | The owner signs the resource, provider key, revision and expiration. Routing authority and permission to execute are separate. |
| Capability | A provider's named interface to a resource. Its declaration describes inputs, outputs, effects and execution mode. Multiple providers may implement the same interface. |
| Grant | A provider's authorization for a particular identity and capability, including any expiry, remaining uses, review requirement and delegation limits. |
| Invocation | One intent to use a capability with particular inputs. A tracked invocation binds its ID to the controller, request digest and scope. |
| Receipt | One node's evidence about an invocation. Keep the observer, status and time distinct from optional output. |

## Six operations

| Operation | Required behavior | Current entry points |
| --- | --- | --- |
| publish | Validate a definition before making it available. Versioned actions stay private. A personal network can automatically share eligible ordinary tools. Replacement withdraws the old target's grants. | add, expose, extension install or update |
| discover | Return visible metadata within the caller's scope. Distinguish an unavailable provider from an empty successful result. A listing cannot authorize execution. | map, loop_search |
| grant | Resolve the subject and exact targets. Apply only the authority the issuer can grant. A finite delegation transfers uses without creating more. | allow, network share, allow --from |
| invoke | Choose an eligible provider and check current authorization there. Bind a tracked request before dispatch. Never switch providers after dispatch could have occurred. | invoke, run, submit, loop_run |
| revoke | Withdraw the specified authority and dependent delegations. Reject subsequent admission under that authority once applied. Propagation to disconnected nodes takes time. | revoke, network unshare, network remove |
| inspect | Return evidence visible in the requesting scope without executing the operation again. Identify whether the evidence comes from the controller or provider. | receipt, job, loop_inspect |

Cancellation controls a specific invocation. Revocation changes permission for future admission and may also interrupt active work. Neither guarantees reversal of effects.

## Address a capability

The stable address of a bound fixed action is `resource.action`. For example, in `model.generate`, the network owner signs the assignment of `model` to one endpoint key. The provider publishes a fixed command whose name and public ID both equal `model.generate`. A caller must have a live grant on that action. Input travels on stdin and the provider defines its format and validates it.

- In the local map, a result with `resource` can be invoked using `capability.id`. The qualified `target` remains available. An arbitrary metadata ID cannot register a route.
- For a bare bound action, look up the key in the verified local directory. This takes precedence over a local name collision and the workspace default. Check folder allow and deny rules against the selected device. An explicit peer or an MCP session restricted to a peer must agree with the assignment.
- An expired or withdrawn assignment reserves the namespace. Refuse execution, including via a qualified name. Outside reserved namespaces, preserve the workspace default or local target. Never broadcast input to discover a provider.
- Reserve the capability, provider key, network generation and binding revision for tracked calls and queued work. A changed decision invalidates pending work, even if the same key is assigned again. A new invocation can use the new decision. The provider checks the revision in the existing `RunBound` request. Old receipts and cancellation remain tied to the original provider.

## Execution and authority

The six operations describe what a node can request. The following design requirements cover the lifetime of a task, including what happens after a call returns. They extend beyond the [implemented wire profile](protocol/LOOP-1.md). See the [threat model](THREAT_MODEL.md) for current enforcement limits.

### Owner and device identity

Keep the human or group owner's root authority offline or split it across independent recovery keys. Enroll each online device with a short-lived, replaceable credential. Routine calls use the device key. Recovery must let the owner revoke a lost device and its dependent grants and enroll a replacement without resetting unrelated devices. A single online device cannot authorize its own recovery.

Revocation stops future access once enforced. Assume any information already disclosed can be retained indefinitely.

### Tasks start with zero authority

A task scopes one step. Core needs a task ID, a deadline and references to explicit grants. A simple health check can use an implicit single-call task with one grant. Task creation confers no ambient device or workspace privileges. Bind each invocation to its task and verify its scope at admission. A task ID alone proves nothing.

The issuer sets each grant's capability, scope, expiry, budget, review and delegation limits. A child can only narrow these terms. Transferred uses come out of the parent budget. Revocation invalidates the entire branch, including queued work and active subscriptions. Check the original issuance so a later grant with the same name cannot revive the branch. Documents, tool output and events cannot grant authority.

Reject any combination of grants that gives one task both raw private reads and public sends, in either order, including through delegation. Check before adding authority. Include capabilities that can transmit arbitrary input, even a nominal read such as a remote search. Keep opaque channels out of private tasks.

### Descriptions and grants expire

Give each description and grant a short validity period and a revision. Bind approval to the reviewed provider, capability revision, inputs and destination. At dispatch and renewal, recheck the binding, grant chain, credentials and task context. If the reviewed terms changed, stop and obtain a fresh decision. End ongoing access at the earliest applicable expiry unless renewed.

A disconnected provider can miss a revocation until synchronization or expiry. Where the owner requires immediate revocation, refuse to proceed without a live authority check. A short lease alone still leaves a window of exposure.

### Effects and delivery

| Interaction | What must be controlled |
| --- | --- |
| Read | A caller asks for data. Repeat only within the current grant and budget. The answer may change and disclosure may be irreversible. |
| Fixed change | A caller requests a specific effect. Record the intent before dispatch. If the reply is lost, mark the outcome unknown and reconcile with the original provider or resource before considering another attempt. A compensating action needs its own authority. |
| Stream | Participants exchange data over time. Bound duration, volume and direction. An opening budget counts sessions. If nested operations cannot be checked, assess the full power of the channel before opening it. |
| Event | A resource initiates delivery under a subscription. Check the source, recipient and live subscription on delivery and replay. Use event IDs to recognize duplicates and a cursor to detect gaps. Authorize any resulting action separately. |

Direction and effect are independent. An event can trigger a fixed change, and a stream can carry both reads and changes. A fixed command can implement a read. Loop tracks fixed actions even when they only read. Cross-peer subscriptions and replay remain proposed.

### Core and host responsibilities

Core defines peer identity, grant chains, task scope, capability contracts and receipts. It can enforce decisions only on calls it mediates. The provider identifies which resource outputs are private. If an operation could return raw private data, require isolation before exposing any result to the actor.

Prefer a narrow operation at the resource, such as returning a count instead of the underlying notes. The owner must still allow disclosure of that answer. A small answer can reveal a secret.

When raw access is necessary, the provider confines its adapter and the host runner starts a fresh isolated actor for the task. The runner blocks direct sockets, shared writable storage, inherited credentials, prior chat and persistent memory. Permit only the scoped input and a protected local review channel. Refuse raw access if the runner cannot enforce those limits. Core does not manage containers, files or conversation history.

A cloud model is an external recipient. Sending raw data there requires a separate decision to trust that host. Loop cannot enforce how a remote recipient stores or uses bytes after delivery. Ordinary commands and hooks today run with the daemon account’s file and network access. See the [provider review and daily trial](sdk/python/README.md).

### Example of a private draft and a public send

1. Give a fresh isolated task only scoped access to private notes and a local draft destination. Close the task after it submits the draft for review.
2. Show the owner the exact outgoing message, attachments, destination and sending account. Bind a one-use approval to those values and an expiry. Keep the reviewed bytes fixed. Any change requires new approval.
3. Start a separate send task with only that approved payload and permission for that exact send. It has no access to the notes, private workspace or previous actor state. A lost reply leaves the send outcome unknown. Inspect the original receipt and check the sending service before any retry. If the outcome cannot be established, leave it unknown.

The handoff releases only the approved result. Core makes no claim to track copies through summaries, edits or saved files.

### Current implementation

The [opt-in task profile](TASKS.md) adds offline directory issuance and recovery, private built-in workers, provider quotes, single-use reviewed requests and local event replay. Existing ordinary calls keep their behavior. The owner CLI and local control socket remain trusted. Cross-peer event delivery and general agent isolation remain open.

### Dependency order

1. Establish the offline owner root, device enrollment, revocation and recovery.
2. Add minimal task scopes and leases. Preserve operation IDs and unknown outcomes through recovery.
3. Implement and test host isolation, including attempts to reuse state across tasks.
4. Enable sensitive workflows with incompatible grants rejected at admission and exact owner-approved handoffs.
5. Add event subscriptions and replay once these boundaries hold.

## Invocation contract

1. Resolve a pinned provider directly. When given an ordered list, consider only those identities. Recheck workspace scope and provider eligibility at dispatch. A cached entry or prior review cannot override a changed grant.
2. Persist a tracked reservation before sending work. If persistence fails, do not send. A duplicate ID in the same controller ledger cannot dispatch again during its seven-day retention window, even with changed inputs. Separate controllers have separate ledgers.
3. A queued request starts in `waiting`. Only one transition to `dispatching`, `cancelled`, `expired` or a local preflight failure can win. A waiting cancellation prevents dispatch. After dispatch, a supported provider can acknowledge a stop request without confirming termination.
4. Admit independent queued work when capacity is free. A running job cannot hold idle slots until it finishes. Bound parallelism and retry unavailable providers without spinning.
5. Report `succeeded` or `failed` on a known outcome. Report `unknown` if execution may have happened and the outcome was lost. A failure can still have side effects. Restart resumes waiting jobs and marks interrupted dispatches unknown. Never infer that a lost response makes replay safe.
6. At 24 hours from submission, waiting work expires and the controller must stop returning queued result previews, including late completions. Cleanup removes payloads independently of job completion. Preserve the ID through the duplicate prevention window. Physical file cleanup can lag the read cutoff.

For example, a provider finishes a write and the reply is lost. The controller can report unknown while a bound provider reports success. Inspect both observations before deciding what to do next. Never create a new operation automatically to resolve uncertainty.

## Compatibility and boundaries

- Clients translate between their own UI and these operations. The provider enforces grants regardless of client. A provider adapter translates a capability into resource-specific work and reports outcomes and supported cancellation behavior.
- Preserve existing wire semantics. If a required constraint such as a binding revision cannot be expressed to an older peer, reject the operation. Never retry through a weaker message.
- Ordinary untracked CLI streams lack durable replay protection. MCP can generate an ID, but callers should supply their own before writes so they know what to inspect after a lost reply. Separate provider receipts currently cover bound calls. See [delegation and recovery](DELEGATION.md).
- A new resource that fits an existing execution mode should need only a provider and declaration. A new mode or stronger guarantee needs an explicit compatibility decision.

## Conformance and remaining work

| Contract | Evidence or open question |
| --- | --- |
| Private publication and replacement | [Extension lifecycle tests](tests/extensions.rs) |
| Name-based calls, shared budgets and client portability | [Disposable demo](examples/proofs/README.md), [CLI and MCP test](tests/mcp_e2e.rs) and [client check](CLIENTS.md#verify-with-a-disposable-network) |
| Finite uses, delegation, revocation, provider cancellation and queue recovery | [Delegation tests](tests/delegation.rs) |
| Review, scope and client consistency | [MCP integration tests](tests/mcp_e2e.rs) |
| Storage failure, expiry and interrupted dispatch | [Controller tests](src/operations.rs) |
| Compatibility | [Conformance checks](conformance/check.py) cover CLI, MCP and an independent socket client. The optional legacy check covers a previous local daemon and ordinary peer calls. Test more version pairs before freezing. |
| Discovery at scale | Stream hash-checked 512 KiB pages for maps larger than one frame. Cap the decoded snapshot at 64 MiB. The current implementation still materializes each complete map. Deltas and incremental indexing remain open. |
| Cost of tracked calls | Each controller update replaces one private record. The suite measures reserve and finish latency and checks unrelated records stay untouched. Startup reads retained records. Provider admission and debit still share the atomic state snapshot. |

For discovery, measure a single pinned invocation separately from listing an entire network. The former should contact only the selected provider. The latter must account for the number of visible results and may return partial availability.
