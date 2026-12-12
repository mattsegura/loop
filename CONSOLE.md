# Loop Network Console

Run `loop web` (or `loop web --cloud` to include Loop Cloud connections in the browser resource view) to open the local owner console. The host requires Python 3.10+ and a running Loop daemon.

## Five sections, three actions

| Section | Purpose |
| --- | --- |
| **My Loop** | Unified resource browser: local capabilities (with explicit trust-tier badges), capabilities shared with you by peers, and optional Cloud connections. |
| **Network** | People, paired devices, and other Loops. Create/join invitations, verify full endpoint IDs, browse peer capabilities, and control open-request opt-in. |
| **Requests** | Incoming requests waiting for fulfillment, outgoing sent requests, and active one-shot offline deliveries. |
| **Shares** | Active bounded grants (pause, reduce, resume, revoke) and published requestable offers. |
| **Activity** | Completed incoming requests, outgoing requests, and finished offline deliveries. |

Header toolbar actions: **`+ Add` · `Share` · `Request`**.

## Capability controls & direct fulfillment

- Capabilities declaring a JSON Schema (`inputs` on Core capabilities or `inputSchema` on Cloud tools) automatically render structured form fields, with a collapsible **Advanced JSON** override.
- Open requests can be fulfilled directly with **Reply with text**, **Fulfill with tool** (any local scoped capability or Cloud tool), or **Share capability** (offer or bounded grant without a mandatory text reply first).
- Local `protocol_stream` and `machine_access` capabilities remain visible in **My Loop** with clear boundary labels and stay excluded from casual bounded sharing.

## Restricted links

| Command | Scope |
| --- | --- |
| `loop web --review CALLER_ID/CAPABILITY` | Review exact execution requests for one caller/capability (run once or decline only). |
| `loop web --companion PROVIDER_ID/CAPABILITY` | Submit, check, and cancel requests for one offered capability. |
| `loop web --questions RECIPIENT_ID` | Submit, check, and cancel open requests for one opted-in recipient. |
| `loop web --display` | Read-only aggregate counts. |

Outside loopback, restricted views require HTTPS (`--listen PRIVATE_IP --cert CERT --key KEY`). The owner dashboard stays on loopback.
