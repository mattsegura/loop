# Use one Loop capability in different clients

Install or expose a capability once on its provider. Each client starts the same local Model Context Protocol (MCP) server over standard input and output. Clients using the same Loop identity, workspace and peer filter see the same grants. No Pi, Claude Code or Codex dependency ships in Core.

Use one Core entry per client. Its three tools are `loop_search`, `loop_inspect` and `loop_run`. The Core provider can reuse an existing authenticated MCP connection. A client using that action never needs the upstream account credentials or a second MCP entry for the app.

Prefer `loop-core` for the local stdio server. Preserve any existing `loop` entry, especially an HTTPS Cloud connection. If configured separately, use distinct names for Cloud and Connect. Check transport and destination before changing any name. These services have independent permissions. [The Doop check](examples/proofs/README.md) exercises the Core path through a provider's existing Cloud connection.

## Try a release without a checkout

Use a release that includes `loop-check.tar.gz`. Download the archive and `SHA256SUMS.txt` from that same release. In an empty directory containing those two files, verify the checksum before extracting. Use Python 3.10+ and the matching installed Loop binary.

```sh
(
  set -eu
  grep '  loop-check.tar.gz$' SHA256SUMS.txt > check.sha256
  if command -v sha256sum >/dev/null; then sha256sum -c check.sha256; else shasum -a 256 -c check.sha256; fi
  tar -xzf loop-check.tar.gz
  cd loop-check
  export PATH="$HOME/.local/bin:$PATH"
  python3 -I check.py
  python3 -I smoke.py --loop "$(command -v loop)" custom
)
```

The first check pairs two temporary identities, grants one weather reading and verifies revocation. The second verifies discovery and invocation from a custom agent client. The checks remove their temporary networks. For an offline install, place the platform binary and checksum list in a trusted release directory and run `LOOP_ARTIFACT_DIR="$PWD" sh install.sh` there with the matching installer.

## Connect a client

For a trusted client on an already paired machine, choose the command for your client. Replace `workstation` with a provider from `loop map`. Check for an existing `loop-core` entry before adding it. These commands change the client's settings.

```sh
pi mcp add loop-core --exposure direct -- loop mcp --peer workstation
codex mcp add loop-core -- loop mcp --peer workstation
claude mcp add loop-core -- loop mcp --peer workstation
```

Keep Loop Cloud under a separate name if you use it. The local server discovers the Core network. `--peer` limits discovery and invocation to that provider and disables local management through this MCP session. Set `--cwd /absolute/workspace` if the client launches servers from a different directory and you want that workspace’s `.loop.json` filters. For a separate key and grants, [pair a named agent profile](README.md#connect-an-agent). An agent with unrestricted shell access to your account can still use your other identities.

Ask the client to find a capability using `loop_search` and show the exact provider and target before calling `loop_run`. For example, a provider named `sample` sharing a read-only command named `ready` accepts these MCP calls after initialization.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"loop_search","arguments":{"query":"ready"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"loop_run","arguments":{"target":"sample/ready"}}}
```

When a search result has a `resource` field, pass its `capability.id` as the target. For example, a client can submit a prompt and check the original provider's receipt without naming the machine.

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"loop_run","arguments":{"target":"model.generate","stdin":"Explain a solar eclipse.","operationId":"prompt-001"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"loop_inspect","arguments":{"type":"receipt","id":"prompt-001","provider":true}}}
```

Use a fresh operation ID for each new request. A configured `--peer` still restricts which provider the client can use. Omit that filter for a client that should follow owner-approved moves between providers. Keep a dedicated identity with narrow grants either way.

The [Python example](examples/clients/smoke.py) includes initialization and a custom client using only the standard library.

## Verify with a disposable network

From the repository root, use Python 3.10+ and a built Loop executable. The default check uses only the custom client and works without an account, API key or model.

```sh
python3 examples/clients/smoke.py --loop target/debug/loop
```

Add `--bound` to give each client one call to `station.ready` in a temporary signed network. Each requested client must print `PASS station.ready`. For example, on a Mac with the clients installed, run the following.

```sh
python3 -IB examples/clients/smoke.py --loop target/debug/loop --bound custom pi claude codex
```

On macOS with `sandbox-exec`, add any installed clients by name. The complete check was exercised with Pi 1.9.1, Claude Code 2.1.346 and Codex CLI 0.177.3.

```sh
python3 examples/clients/smoke.py --loop target/debug/loop custom pi claude codex
```

The default pairing check prints `PASS sample/ready` for each client. Both checks start two temporary Loop nodes with relays disabled, install a temporary extension on the provider, pair the nodes and grant only one fixed, no-argument command. The command reads a random value from its installed snapshot after the original file has been removed. On exit the test stops both daemons and discards the temporary homes.

The native clients use their actual MCP implementations. A local HTTP fixture supplies scripted model responses requesting discovery and invocation. The test requires the target name and the random result to come back through each client. The harness limits client network access to the local fixture and Unix sockets, and configures tool permissions only in the disposable session. Keep normal approval policies in your everyday client. The test covers transport and invocation. It does not measure model reasoning, cross-host reachability or Cloud connectivity.
