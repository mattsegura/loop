# Try Loop with your own software

Python 3.10+ and a matching development build are sufficient. No Cloud, Connect, browser login or API key is involved. Start with the fully disposable check from the repository root.

```sh
cargo build --locked
python3 -ISB conformance/check.py --loop target/debug/loop
```

It uses two short-lived identities at a time on one computer, with relays disabled. It writes synthetic data, reads a selected skill, checks a synthetic Chromium bookmark file, exercises the Rust CLI, MCP and the [independent Python client](../../examples/clients/loop1.py), and compares paged discovery and receipt writes. Pass `--legacy-loop /absolute/path/to/older/loop` to exercise an older daemon, ordinary peer calls and receipt migration in another temporary directory.

## Ask a person from a local app

Use the socket only in an application trusted to act as its local owner. The caller and recipient must be paired. Replace the sample peer names with verified device IDs. The [request guide](../../REQUESTS.md) explains the limits and how to decline or stop receiving questions.

On the recipient's device, opt in to Alex's questions once.

```python
from loop_client import Owner

owner = Owner("/absolute/path/to/studio/loop.sock")
owner.receive("alex", True)
```

In the caller's app, keep the operation ID before submission.

```python
from loop_client import Loop

client = Loop("/absolute/path/to/alex/loop.sock")
if client.offers("studio").get("acceptsRequests"):
    request = client.ask_person("studio", "daily-01", "How is the build?")
```

The recipient can use `owner.inbox()["requests"]` to find a pending item with `person` set. Review `owner.review(ticket)` and confirm the sender and question before calling `owner.reply(ticket, "Passed")` or `owner.decline(ticket)`. The caller can check `client.person_status("studio", "daily-01")` after reconnecting, or use `client.cancel_person("studio", "daily-01")` while waiting.

A second client in the same caller identity and workspace can check the same operation. This Node.js example runs from the repository root with no external modules.

```js
import { people } from "./sdk/node/people.mjs";
const client = people("/absolute/path/to/alex/loop.sock");
const receipt = await client.status("studio", "daily-01");
console.log(receipt.status);
```

After answering, the recipient can call `owner.follow_up(ticket, "build")` to offer an eligible, reviewed command to the original sender. The sender can check `person_status` for a `followUp` object. A separate action request and owner decision are still required.

For a restricted questions link, use `Remote` from [loop_remote.py](loop_remote.py). Construct it from the private link, confirm the expected recipient through `snapshot()`, and pass a fresh `uuid.uuid4().hex` ID and text to `ask_person(id, text)`. Keep the ID and use `person_status(id)` or `cancel_person(id)` within the same session. The link fixes the recipient and does not provide owner access. Do not log or publish it.

The [directory example](../../examples/directory/) uses the Python client to select a verified contact and check that contact's live offers.

## Start a private notebook

The following commands keep a development identity and notebook in a separate temporary directory. The builder creates a fresh package without importing provider code. It prints the requested isolation, source paths and writable directory.

```sh
demo="$(mktemp -d /tmp/loop-demo.XXXXXX)"
bin="$PWD/target/debug/loop"
"$bin" --dir "$demo/node" up --name notebook --no-relay
python3 -ISB sdk/python/loop_provider.py build examples/providers/memory.py \
  --name memory --output "$demo/memory" --data "$demo/notes"
"$bin" --dir "$demo/node" extension inspect "$demo/memory"
```

Review the program, fixed arguments, code, declaredAuthority, effect, timeout, grant requirements and directory. The reviewed digest covers the installed package and resolved executable path. It cannot attest to the content of the interpreter, mutable external data, owner hooks or a publisher's claims. Supply the digest printed by inspect.

```sh
"$bin" --dir "$demo/node" extension install "$demo/memory" --digest REVIEWED_SHA256
printf '%s' '{"key":"theme","text":"dark"}' | \
  "$bin" --dir "$demo/node" invoke local/memory.store loop.memory.store@1 --operation-id write-1
printf '%s' '{"key":"theme"}' | \
  python3 -ISB examples/clients/loop1.py --socket "$demo/node/loop.sock" \
  invoke local/memory.recall loop.memory.recall@1 --operation-id read-1
"$bin" --dir "$demo/node" receipt write-1
```

For an agent, launch `"$bin" mcp --dir "$demo/node" --cwd "$PWD" --no-relay` as a separate stdio MCP server. Search for `loop.memory.recall@1`, check the provider and schema, then call `loop_run` with the following arguments.

```json
{"target":"local/memory.recall","class":"loop.memory.recall@1","arguments":{"key":"theme"},"operationId":"agent-read-1"}
```

Keep the ID before sending the request. If the reply is lost, use the same client scope to inspect the receipt. Do not generate a new ID to retry automatically. Stop the demo with `"$bin" --dir "$demo/node" down`. The private files remain under the path printed by `echo "$demo"`. Choose a persistent private location outside the package for a daily notebook. Rebuilding a package can reuse a matching private data directory. Removing an extension leaves that directory intact.

## Connect a selected skill or browser file

Choose only files you intend the provider to read. Build each package on its provider device. Review and install each using the same commands as for memory.

```sh
python3 -ISB sdk/python/loop_provider.py build examples/providers/skills.py \
  --name skills --output "$demo/skills" --source guide=/absolute/path/to/SKILL.md
python3 -ISB sdk/python/loop_provider.py build examples/providers/bookmarks.py \
  --name bookmarks --output "$demo/bookmarks" --source bookmarks=/absolute/path/to/Bookmarks
```

- **Skills** accepts repeated named sources. Read up to 8192 bytes of UTF-8 per file by label. The adapter never executes a skill. Treat returned instructions as untrusted content.
- **Bookmarks** reads one live Chromium-format JSON file up to 8 MiB. It reads the whole file inside the adapter. Search returns up to ten titles and HTTPS origins. URL paths, credentials, query strings and fragments are excluded from the origin. Titles and internal hostnames can still be sensitive. Begin with a curated copy. The adapter has no browser cookies or browser control API.
- **Memory** stores plaintext SQLite data in one notebook shared by all authorized callers. A search grant can disclose multiple notes. Isolate different audiences with separate providers and directories. A deletion does not guarantee forensic erasure.
- **All three** receive only fixed arguments and JSON stdin. The SDK loads adapter code after applying a local sandbox. macOS uses the system sandbox library and permits system and Python runtime reads, file metadata, package reads and selected data. Linux uses /usr/bin/bwrap with separate namespaces, a read-only runtime and selected mounts. Both allow writes to the declared data directory. Missing confinement fails closed. The explicit `--isolation process` fallback runs trusted code with host user privileges, including host file and network access. Never use it to inspect untrusted code. The package launcher, runtime, source paths and hooks require owner review. A different launcher can ignore its own authority declaration.

## Write another provider

Use a top-level function with literal `@action("resource.action", "vendor.operation@1")` and the signature `handler(input, policy)`. Return an object. Raise `Rejected("not_found")` or `Rejected("unavailable")` only before effects. Unexpected errors produce an uncertain result. Use `read_source(policy, label, limit)` for a selected regular file. See [the three adapters](../../examples/providers) and [the shared contracts](../../protocol/classes.json).

Pass `--classes FILE` for a new class library. Each entry provides description, effect, safeToRetry, inputs and outputs. The SDK supports closed objects, bounded strings, arrays and integers, and booleans. Both schemas must have object roots. The SDK validates the input before calling the handler and the output before returning it. It sets a 15-second command timeout. Class names version behavior separately from the extension release number. Use a new major when semantics change. See the [draft specification](../../protocol/LOOP-1.md).

## Daily trial before freezing the protocol

Use two actual devices and matching builds with dedicated directories. Pair through a [manual network](../../SHARING.md#bind-a-resource-and-grant-a-single-action). On the owner assign `skills` to the provider, then on the provider grant only `skills.read` to the verified caller with a short expiry and a finite use count. Check the actual caller map before invoking. No class action joins personal sharing automatically.

Over multiple days, read a selected guide from an agent, edit it on its original device and read the change from another client. Store and recall a disposable note. Try a curated bookmark query. Interrupt a call, inspect both receipts, expire a grant and revoke another. Record client and daemon versions, duration, unexpected prompts, incorrect routes, stale listings and unresolved outcomes. Keep private payloads, tickets and keys out of reports. Verify a second operating system and real network transitions before declaring interoperability stable.

## Call the trusted local controller

The standard-library [client SDK](loop_client.py) supports discovery, versioned invocation, receipts and the [request workflow](../../REQUESTS.md). Set the socket path to the intended local identity and use the same workspace for discovery and invocation. A process that can open this socket has administrator access. The two Python classes organize methods only.

```python
from loop_client import Loop

client = Loop("/absolute/path/to/identity/loop.sock", cwd="/absolute/workspace")
offers = client.offers("studio")
print(offers)
```

Check the provider and choose one offer before sharing input. Use `client.ask(peer, target, offer, operation_id, text=prompt)` for execution, or omit text for an access-only request. Use `client.status(peer, target, operation_id)` on reconnect. The provider's private Owner UI can call `review`, `run_once`, `approve` and `decline`. See [the executable example](../../conformance/requests.py).

## Connect a restricted client

Use [loop_remote.py](loop_remote.py) with a private [companion or review link](../../CONSOLE.md). Keep the local Unix socket on its host. It carries owner authority. Use a separate restricted server instance for each role.

```python
from getpass import getpass
from uuid import uuid4
from loop_remote import Remote

caller = Remote(getpass("Companion link "))
offer = caller.snapshot()["offers"][0]["offer"]
operation = uuid4().hex
print(operation)
request = caller.ask(offer, operation, "Hello")
print(caller.status(operation)["status"])
```

Save the operation ID before sending. Reuse it within the same live session for status or cancellation. A new companion session has its own ID space. A reviewer uses a separate link, calls `review(ticket)`, checks the peer, action and input, then explicitly chooses `run_once(ticket)` or `decline(ticket)`. Pass `trusted_ca` to select a private CA certificate for HTTPS.
