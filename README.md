# Loop

**Connect what you have. Share what you can do. Ask for what you need.**

Your Loop brings together your devices, agents and the people you work with. Ask someone a question even if they have no tool for it. They can answer by hand, then offer a reusable action for next time. They decide separately who can run it and how often.

For example, ask a teammate whether the latest build passed. They can answer “yes” today and offer a build status check tomorrow. You can request that check from any authorized client without getting a login to their build server.

[Install Loop](#install) or [download the release](https://github.com/mattsegura/loop/releases/latest). **Upgrading?** Stop the daemon and back up its entire data directory before starting 4.2. [Read the migration notes](#grant-access-to-a-capability).

### Try it from source

For a guided local demo, run the commands below. Two private dashboards open with separate temporary identities, no relay and one synthetic build status action. The demo stops after 15 minutes or when you press Ctrl+C. Keep both tabs private. They have local owner authority. Add `--check` to the Python command for automated verification without opening a browser.

```sh
cargo build --release --locked
python3 -ISB examples/two_loops.py
```

For a local trial, start with a fresh identity:

```sh
cargo build --locked
demo="$(mktemp -d)"
target/debug/loop --dir "$demo" up --name studio --no-relay
target/debug/loop --dir "$demo" home --name "Studio Loop"
target/debug/loop --dir "$demo" web
```

Open the private URL in your own browser. In **People**, pair another device running 4.2 and verify the endpoint. Allow questions from that contact. **Inbox** offers a manual reply or decline. **Activity** lets you check the original question. Stop the web process with Ctrl+C, then run `target/debug/loop --dir "$demo" down`. The browser host needs Python 3.10 or later.

- [See your Loop](HOME.md) and share a signed name across personal devices.
- [Ask a person or request an action](REQUESTS.md) and [queue a question for later](OUTBOX.md).
- [Open the dashboard](CONSOLE.md) or issue a restricted, temporary browser link.
- [Build a scoped directory](examples/directory/README.md) for a team or business.
- [Run an always-on private provider](examples/provider-service/README.md) on Linux or macOS.
- [Check verification and remaining limits](VISION-CHECK.md).

### Who can use what?

| Group | Default access |
| --- | --- |
| **Your Loop** | Your trusted devices share `personal` tools automatically. `manual` tools require explicit grants. |
| **Your Agents** | Act through a device with workspace scope and owner access by default (`--review` for local review), or use a separate `--agent <name>` key with manual grants. |
| **Other Loop** | Other people and external devices (including `--directory` Bind contacts) get only what you explicitly share. |

Use **i** to add a trusted device to [Your Loop](#personal-device-network) or **g** to connect to **Other Loop**. New commands, pipes and tunnels default to `personal`. Use `--manual` to restrict sharing. Shells, reviewed extensions, bound resources and versioned actions stay manual. Change a tool's mode with `loop target mode <name> personal|manual` (or `--personal` / `--manual` when exposing). Each side sees its own trusted devices as **Your Loop**.

A raw service can expose every operation available to its credentials. A fixed command can still be powerful. Review its program, input handling and effects before sharing. See [the three provider checks](examples/proofs/README.md) and [Bind and Dial](SHARING.md#bind-a-resource-and-grant-a-single-action).

The CLI, terminal dashboard and local MCP server share one Rust executable. Pairing, discovery, calls and revocation work without a Loop account or Loop Cloud. [Connect Pi, Codex, Claude Code or a custom client](CLIENTS.md).

[Reuse a connected app](EXTENSIONS.md#reuse-a-connected-app) · [Share with a verified contact](SHARING.md) · [Find, create and import extensions](EXTENSIONS.md#find-create-and-import-packages) · [Connect an agent](CLIENTS.md)

See [offline ownership and bounded tasks](TASKS.md) for the opt-in recovery, isolated draft and reviewed send workflow.

## Ask before sharing

[Request a specific action](REQUESTS.md) on a paired device. An owner can review a prompt in the dashboard, run it once or allow more calls with a limit. An access-only request runs nothing. Use `loop requests --help` for individual pause, resume, reduction and revocation. This experimental workflow requires matching 4.2 builds.

## Start with Loop 4.2

Run `loop login` to sign in with the optional `loop-cloud` companion. For local pairing, no account is required.

Run `cargo build --locked` and use `target/debug/loop` from this checkout. Run `target/debug/loop ui --demo` for a read-only tour. On a fresh dashboard press **s** to start, **i** to connect your own device, **g** to invite a guest or **m** for agent setup. Press **J** on the receiving device. A guest needs a separate grant.

`loop --help` shows everyday commands. Run `loop help advanced` for the full list and `loop share --help` for examples. The native binary handles fixed commands, contacts and bounded sharing. Optional integration helpers still need Python.

Check `loop status` for the running daemon version. Use `loop doctor studio/ready` to check visibility without invoking a tool. A relay advertisement reports a known address and does not prove relay health. With the daemon running, `loop doctor --fix` can remove group and other permissions from your own device key. It never creates a key, changes a grant or restarts the daemon.

## Try the versioned actions

The source tree includes a [Python SDK and three local providers](sdk/python/README.md) for a SQLite notebook, selected skill files and Chromium bookmarks. They work locally without an account. Remote access requires a signed assignment and a finite, expiring grant. Personal sharing excludes these actions.

For a map entry with `capability.class`, use `loop invoke` or supply that exact class and an arguments object to MCP `loop_run`. The [draft wire profile](protocol/LOOP-1.md) explains the independent client, receipts and page limits. Run all three providers against disposable data with the following commands.

```sh
cargo build --locked
python3 -ISB conformance/check.py --loop target/debug/loop
```

**Upgrade warning** — Use a fresh data directory for the trial. Starting this daemon migrates the controller ledger to `operations.d/` and writes a format marker to `operations.json`. Earlier daemons cannot read the migrated ledger. Back up the complete stopped directory before using an existing identity. Restoring a stale snapshot can lose replay protection for later calls.

## Call a capability by name

In Loop 4.2, an authorized caller can use the same name from a terminal, an application or an agent. For example, if your network offers `model.generate`, you can send a prompt without configuring the model server on the caller.

```sh
loop map model.generate
loop doctor model.generate
printf '%s' 'Explain a solar eclipse.' | loop run model.generate
```

An application can read JSON from `loop --json run`. An MCP client can call `loop_run` with `{"target":"model.generate","stdin":"Explain a solar eclipse."}`. Use a [tracked call](DELEGATION.md#run-once-and-inspect-the-outcome) for a receipt you can inspect later.

The network owner [assigns the resource](SHARING.md#bind-a-resource-and-grant-a-single-action) to a provider. The provider publishes a fixed action and grants access to specific callers. Moving the resource requires a new assignment and fresh grants. Clients keep using the same name. An unassigned command keeps its local or workspace default behavior.

Try the complete flow with two disposable identities and a simulated model that echoes its input. This uses Python 3.10+ on macOS or Linux, with relays disabled. It checks 100 successful calls, duplicate protection, exhaustion and revocation.

```sh
cargo build --locked
python3 -ISB examples/proofs/check.py --loop target/debug/loop --demo
```

## Install

Open Terminal on a Mac or 64-bit Linux machine and paste this command to install Loop and open the dashboard.

```sh
curl -fsSL https://github.com/mattsegura/loop/releases/latest/download/install.sh | sh && "$HOME/.local/bin/loop"
```

The [installer](install.sh) selects the current ARM64 or x64 release, checks its SHA-256 digest and installs into `~/.local/bin`. It needs no account or administrator password. To open Loop again, run `loop` or `"$HOME/.local/bin/loop"` if that folder is outside your PATH.

- **Explore on one device.** Run `"$HOME/.local/bin/loop" ui --demo` for a sample network. Press `q` to quit.
- **Connect your own devices on this build.** Press `s` to start, `i` to name your other device, Enter to invite it and `c` to copy. On the other device press `J`, paste and press Enter. Your [personal network](#personal-device-network) shares `personal` tools automatically. For someone else, use `g` or `loop invite` (or `loop network invite <name> --directory` for Bind routes) and choose [individual grants](#quick-start).
- **Connect an agent.** Use [the local MCP server](#connect-an-agent) with a separate identity for each agent.

You can also [download a binary](https://github.com/mattsegura/loop/releases/latest) or use Homebrew on macOS and Linux.

```sh
brew install mattsegura/tap/loop
loop
```

<details>
<summary>Build from source with stable Rust</summary>

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
cargo build --locked --release
mkdir -p "$HOME/.local/bin"
cp target/release/loop "$HOME/.local/bin/"
```

</details>

## Add an app you already use

“Add Doop to my Loop” starts with what is already connected. In Loop 4.2, `loop add doop` looks for existing targets, programs, installed apps, skills and agent server registrations. It only reports candidates. If Pi already has a Loop Cloud connection named `loop`, `loop add doop --from pi:loop --only get_guide` previews a target that can read Doop guides. The sign-in stays on the provider.

[Review, install and test the connection](EXTENSIONS.md#reuse-a-connected-app). The owner chooses which tools are available and separately decides which devices can use them.

## Connect existing software without a package

Start with a program, MCP server, local listener or Unix socket. For a repository or archive, the [Loop skill](skills/loop/SKILL.md) guides an agent through reviewing the software, setting it up on the provider and testing the smallest useful action. The original project needs no Loop files.

With matching 4.2 builds and a running daemon, try a fixed command on the provider.

```sh
loop add --discover /bin/echo
loop add --check greeting --desc "Test connection" -- /bin/echo hello
loop add greeting --desc "Test connection" -- /bin/echo hello
loop target inspect greeting
loop run local/greeting
loop target disable greeting
loop target list
loop target enable greeting
loop expose cmd greeting --no-args -- /bin/echo updated
loop run local/greeting
loop target remove greeting
```

Discovery also recognizes GitHub URLs, project markers, archives, HTTP(S) URLs, ports such as `:8799` and Unix sockets. It checks the scoped Loop map and local filesystem without fetching, installing or executing the input. A match is a setup hint. Verify the service separately.

Disabling keeps the definition across restarts and reserves its name. Replacing an active target with `loop expose` resets its metadata and share mode. Disabling or replacing clears old grants. Personal sharing applies to `personal` tools that are re-enabled or replaced. Check `loop access` for effective access. Removal unregisters the target without uninstalling its software. Manage package-owned targets through their package.

## Try an extension in a disposable network

If your release includes `loop-check.tar.gz`, [try a scoped grant and a custom agent without a checkout](CLIENTS.md#try-a-release-without-a-checkout). The example uses two temporary identities. Pairing connects the peers, the grant permits one capability, and an invocation returns a synthetic temperature. The check then revokes access and verifies denial.

From the source checkout on macOS or Linux, build Core and review [the host adapter](extensions/host/adapter.py) and its [manifest](extensions/host/loop.json). This example uses Python 3 on the provider. It reads local system metrics and grants no remote access.

```sh
cargo build --locked
demo=$(mktemp -d)
target/debug/loop --dir "$demo" add --check ./extensions/host
target/debug/loop --dir "$demo" up --name demo --no-relay
target/debug/loop --dir "$demo" add ./extensions/host
target/debug/loop --dir "$demo" run local/health
target/debug/loop --dir "$demo" extension remove host
target/debug/loop --dir "$demo" down
```

An extension is a local directory containing a manifest and any adapter files. Core handles identity, transport, discovery and grants. Extensions translate actions into the protocol a device or service understands. They can wrap an existing executable, a stdio server or a loopback TCP service. [Write an extension](EXTENSIONS.md) or [browse the examples](extensions/README.md).

## What's in my Loop?

Run `loop map` or use the local MCP tool `loop_search` for the active Core identity and workspace. A listing tells you which capabilities you can reach. Check the service itself before relying on it.

Run `loop inventory` for a compact Core view. Add `--cloud` for a combined view with a separately configured Cloud CLI, or pass the Cloud connections JSON to `loop inventory --cloud-stdin` through standard input. The helper keeps device targets and Cloud connections in separate sections. It sends no device inventory to Cloud. If either source fails, the other remains visible and the script exits with code 1. With a Cloud MCP session, the [Loop skill](skills/loop/SKILL.md) can combine Core results with `loop__search` connection metadata directly.

## Grant access to a capability

Pairing adds a contact. Each host chooses the exact capabilities that contact can use. For example, after pairing a device named `reviewer`, give it ongoing access to `status` and one supervised call to `report` in the next hour.

```sh
loop add status --desc "Check availability" -- /bin/echo ready
loop add report --desc "Read a sample report" -- /bin/echo complete
loop allow reviewer --only status
loop allow reviewer --only report --keep --max-uses 1 --ttl-secs 3600 --approval-required
loop access
```

When the caller runs `loop run workstation/report`, the host can press **P** in the dashboard or run `loop approvals` and `loop approvals approve <id>`. The call waits up to 60 seconds. Denial preserves the use. After validation and authorization, Loop persists the debit before running hooks or opening a connection. A later failure still counts. Each named capability gets its own limit. One tunnel use covers the whole connection, including nested MCP requests. Expiry cancels active calls and tunnels.

`--only` replaces the peer’s grants. Add `--keep` to replace just the named entries. `--all` includes only currently exposed capabilities and is required for shell access. Replacing or removing a capability clears individual grants. Run `loop revoke reviewer` to disconnect the device and clear all its grants.

**Upgrading from v4.1.0** — Back up the data directory before starting the new daemon. State version 3 retains exact grants for existing capabilities. Implicit access, wildcard entries and auto-allow invitations are discarded. Review `loop access` after upgrading. Use matching CLI and daemon builds. Before converting a legacy controller ledger, the daemon saves its original state and ledger inputs under `pre-4.2/`. This partial copy excludes identity keys. Keep a complete stopped backup separately. Only restore a pre-upgrade backup before any new operations or permission changes. Restoring stale receipts or grant counters can repeat a write or restore spent access. Experimental state with an `actions` ledger requires a separate directory or a pre-experiment backup.

## How it works

Loop uses [`iroh`](https://iroh.computer) QUIC for device connections. It can use a relay when routers prevent a direct connection. The relay is separate from Loop Cloud. For direct connections only, start both devices with `loop up --no-relay`. They must be able to reach one another over the network.
- **Cryptographic peer identity & directional trust:** local `0600` Ed25519 keypair (`device.key`), single-use `loop1_` invite tickets, directional trust (`loop join` enables outbound calls without exposing your local targets back), and instant peer revocation (closing sockets and cancelling running commands).
- **Default-deny whitelists (and optional open mode):** expose specific commands (`loop expose cmd`), long-lived stdio streams (`loop expose pipe`), local TCP/Unix ports (`loop expose tcp|unix`), or open command execution (`loop expose shell` for peers granted `loop allow <peer> --all`).
- **Portable folder scopes (`.loop.json`):** commit allow/deny globs inside a workspace to filter what local callers see and invoke (host-side whitelists remain the security boundary).
- **Language-agnostic process hooks (`loop hook`):** attach fail-closed `before_call` (commands, pipes, and tunnels) and `after_call` (command output) programs in Rust, Go, Python, JS, or bash over stdin/stdout JSON for Vault injection, output redaction, guardrails, or audit logs.

**Optional hosted features** include the web dashboard, OAuth MCP gateway, encrypted Vault, Guard PIN approvals, Profiles, Skills and hosted Memory. These belong to Loop Cloud. Connecting an agent to [local Loop](#connect-an-agent) leaves those services off.

## Terminal dashboard

In an interactive terminal, run `loop` to open the native Rust dashboard. Run `loop ui --demo` first to explore a read-only sample network with animated traffic. The demo works offline and never connects to a daemon, opens your logs, or changes device access.

The dashboard ships in the same executable as the CLI. The terminal installer creates `loop-ui` as a symlink to `loop`, so `loop-ui --demo` and `loop ui --demo` run the same code.

Home shows your device and the selected device. **Connected** means Loop has an open link. **Paired** means the device is saved and the link is idle. **You share** describes its access here. Press Enter to check what you can use there. The check respects the current folder’s rules and runs no tools. Its result stays on screen for up to a minute.

Use `loop ui --supported-devices` for platform support or `loop ui --once` for a plain-text snapshot. The older `--tab map` and `--tab overview` options open Home. `--tab targets` opens Tools.

| Key | Action |
| --- | --- |
| `1`–`3` or Tab | Home, Devices, Tools |
| Enter | On Home, check the selected device’s tools. In Devices, open the selected device on Home. |
| `l` | List the available tools after a check |
| `d` / Esc | Show connection details or return Home |
| `4` / `5` / `6` | Hooks, logs, Home |
| ↑ / ↓ or `j` / `k` | Select a device or scroll a list |
| Ctrl+K or `:` | Search commands. Press Enter to run one. |
| `s` / `D` | Start Loop or confirm shutdown |
| `i` / `g` / `J` | Add a device to Your Loop, connect to Other Loop, or join with a ticket |
| `p` | Turn automatic sharing on or off on this device in an existing network |
| `a` / `x` | In Devices, choose a tool or remove a network member on the owner. For other contacts, `x` revokes local access. Enter previews 10 calls in 10 minutes for a fixed action. The picker’s `p` previews unlimited access. Tunnels, pipes and commands with arguments always show an unlimited access warning. Review before confirming with `y`. |
| `T` | Choose when a local agent acting for Your Loop needs your approval |
| `P` | Read a pending request with →. Press `y` to approve once, `n` to deny, or `T` to approve it and trust the local session |
| `t` / `v` / `?` | Cycle Tide, Ember and Paper themes, check device support, or show help |
| `q` | Quit the dashboard and leave Loop running |

For a personal network, ask the owner agent to invite a named computer or use `loop network invite <name>`. Open the private link on the receiving computer in Loop Connect with Core running. Compare the owner fingerprint before choosing **Join network**. If your chat blocks app links, paste the link into **Add → Open invite** or press `J` in the Core dashboard. Set `LOOP_CONNECT_SITE` on the issuing daemon to the trusted HTTPS installer directory (with trailing slash) to offer installation and return to the same invite. Without that setting Core generates a desktop app link. The link expires after one hour and is single-use. JSON clients receive `joinLink` alongside the legacy ticket and command.

To pair a guest, start Loop on the first device, press `g`, then `c` to copy the private ticket. On the other device press `J`, paste the ticket, and press Enter. The ticket expires after one hour. Review the pending peer on the first device before granting access. For access to specific targets only, use `loop allow <peer> --only <exact-name>`.

In Details, the graphs show receive and send rates across active peer connections and the highest selected-path round-trip time (RTT). **Idle** means there is no open connection. The map shows links from this machine and never dials peers just to draw them. Older daemons lack measurements. To enable them, restart with the new binary when it is safe to disconnect active peers.

For an isolated live session use `loop ui --dir "$(mktemp -d)" --no-relay`. Press `D` before leaving to stop that temporary daemon. Regular commands including `loop status`, `loop --json peers` and `loop --help` still work. With redirected input or output, bare `loop` prints help.

## Connect an agent

An agent acts through a device. A local client running `loop mcp` uses your device in **Your Loop** and can administer it directly. Use `loop mcp --review` to require approval. The **T** setting controls those prompts. It never changes which devices belong to Your Loop or what **Other Loop** can use.

**Change prompts for one agent session**

1. Open Loop and press **T**. If your agent is missing, run `loop_search` from that client with Loop running.
2. Use ↑ or ↓ to select the agent. Match the workspace and short session ID with `agentSession.id` from `loop_search`. Clients choose their own display names.
3. Press Enter on **Trust this agent**, then **y** to confirm. The next local change takes effect without another prompt.
4. To undo it, press **T**, select the session, choose **Restore review** and confirm.

You can also press **T** on the last page of a local request in **P**. Confirming approves that request and trusts its session. Other pending requests remain undecided. The requesting client must still resume the approved request once. Remote calls never offer this shortcut.

The dashboard setting ends when the MCP process or Loop daemon restarts. Plain `loop mcp` starts trusted on each launch.

```json
{"mcpServers":{"loop":{"command":"loop","args":["mcp"]}}}
```

**Only use this for clients you trust to administer your device.** This client uses your device's permissions and can invite or remove devices, run programs and grant access without another prompt. Workspace scopes, remote grant limits, hooks and remote approvals still apply. The dashboard can restore review for the live session. Add `--review` and reconnect to keep review enabled. A tool call cannot set this option. It cannot be combined with `--agent`, `--peer` or `--no-scope`.

For an agent with its own key, contacts, grants and receipts, configure a named profile.

```json
{"mcpServers":{"loop-core":{"command":"loop","args":["mcp","--agent","reviewer"]}}}
```

The example uses `<data-dir>/agents/reviewer`. To pair it, start the profile daemon and join using that directory. On the provider, grant access to the new peer. Use `--peer workstation` in the MCP arguments to limit the client to one provider and disable local administration.

```sh
profile="$HOME/.loop/pipe/agents/reviewer"
loop --dir "$profile" up --name reviewer
loop --dir "$profile" join "$LOOP_TICKET" --name reviewer
```

A profile separates Loop identities. A client with unrestricted access to your OS account can still reach your other keys and sockets. Use a separate account for untrusted clients.

The installer also provides `loop-mcp` as a shortcut. If a previous daemon is still running, restart it with the new binary when it is safe to disconnect peers. Reconnect existing MCP clients to load the new tool descriptions.

The server starts Core when the first live call needs it. Initializing the client, listing tools and reading operation schemas work offline. Use `--no-auto-start` to require an existing daemon or `--no-relay` to start in direct-only mode. `--dir` selects the device data directory. `--cwd` selects a workspace for live `.loop.json` checks, including `loop/*`. Restricting a session with `--peer` disables local administration.

| Tool | Example arguments | Result |
| --- | --- | --- |
| `loop_search` | `{"query":"loop/"}` | Built-in operations and their approval requirements |
| `loop_inspect` | `{"type":"operation","target":"loop/target.expose"}` | Accepted arguments for every target kind |
| `loop_run` | `{"target":"loop/device.list"}` | Devices and inbound permissions |
| `loop_run` | `{"target":"loop/device.invite"}` | A ticket, or a pending request when review is enabled |
| `loop_inspect` | `{"type":"approval","id":"<id>"}` | Current decision in the requesting session |
| `loop_run` | `{"target":"loop/permission.resume","arguments":{"id":"<id>"}}` | The single-use ticket after owner approval |

With `--review`, changes to devices, networks, targets and hooks require the local owner's approval. Inspect `requiresApproval` for the current client. A trusted client can still request review with `loop/permission.request`. Press **P** in the dashboard, or run `loop approvals` to see the proposed change and `loop approvals approve <id>` or `loop approvals deny <id>` to decide. An approval is valid for five minutes from the request and authorizes the saved payload once. The requesting MCP process must stay connected. Restarting Core clears pending approvals. A join ticket is private. Share it only with the intended device. Pairing leaves inbound access pending until the host grants specific targets with `loop/device.allow`.

Management applies to the local device behind each MCP connection. To manage both ends of a pairing, connect the agent to each device's local server or have the other owner complete their side. Remote peers use only the host's authorized targets. Treat any exposed shell, arbitrary command runner or access to the owner’s control socket as equivalent to the owner's privileges. Folder filters are cooperative. Keep privileged targets out of untrusted sessions.

For a command or nested MCP tool, supply a stable `operationId` when retrying could repeat a write. Check `loop_inspect` with `{"type":"receipt","id":"<operationId>"}` before retrying. For a directly addressed bound action, add `"provider":true` to query the original provider. `loop cancel <id>` requests a stop for that call. Check the receipt and verify external effects separately. Use `queue: true` for a command that can wait for an approved provider. `loop/job.list` and `loop/job.cancel` operate in the current workspace.

## Supported devices

Loop Core runs natively on **macOS and Linux**. Run `uname -sm` to check your machine. The installer recognizes `arm64` or `aarch64` for 64-bit ARM and `x86_64` or `amd64` for 64-bit Intel and AMD.

| Device | How to run Loop Core |
| --- | --- |
| Mac | Install directly on Apple silicon or 64-bit Intel. |
| Linux PC, server or VPS | Install directly on x64 or arm64. |
| Raspberry Pi | Use the arm64 build with 64-bit ARM Linux. There is no 32-bit build. |
| NAS or Docker host | Use a compatible Linux environment or Linux container. Loop can access what is available inside that environment. |
| Windows | Try the Linux installer inside WSL2. This is untested and there is no native Windows build. |
| Android | Experimental only. The static Linux binary may run in 64-bit Termux. |
| iPhone, iPad or smart TV | Use an SSH client to operate a supported computer. Loop runs on that computer. |

## Delegate a capability

If Alice and Bob have each paired with `workstation`, its owner can let Alice transfer some of her calls to Bob. Use matching builds that support `--delegatable` on all three devices.

```sh
# On workstation
loop allow alice --only report --keep --max-uses 3 --ttl-secs 3600 --delegatable

# On Alice’s machine, where Bob is also a known peer
loop allow bob --from workstation/report --max-uses 1

# On Bob’s machine
loop run workstation/report
```

Alice has two calls left. Bob gets one call with the original expiry and any owner approval requirement. If Alice does not know Bob by name, she can use his verified full endpoint ID. Bob cannot pass his call on. Replacing or revoking Alice’s grant removes Bob’s access through it. Check `loop access` on the provider to see both grants.

Use `loop add --discover <name>` to look for an interface, `loop access` to see who can use it and `loop doctor <peer>/<target>` to diagnose a missing target. [Walk through adding and verifying a capability, tracking a write, queueing on an always-on controller and transferring or recovering a network](DELEGATION.md).

## Personal device network

**Add only your own trusted devices to a personal network.** Creating a network and joining with a personal invite enable automatic sharing of `personal` tools. New commands, pipes and tunnels default to `personal`. Use `--manual` to restrict sharing. Shells, reviewed extensions, bound resources and versioned actions stay manual. Individual overrides and revocations take precedence.

Use `loop invite` (or `loop network invite <name> --directory` for Bind routing without entering Your Loop) and `loop allow <peer> --only <name>` for a guest. Guest and directory invites share nothing automatically.

The owner signs the device list and controls enrollment. Once enrolled, members can discover each other's shared targets and call them directly while the owner is offline. Each calling device needs a running Core client or agent. An agent running only on a sleeping laptop cannot issue calls.

Use matching builds from this checkout on each machine for automatic sharing. For a local build, use `./target/debug/loop` after `cargo build`. Use a separate `--dir` per device if simulating multiple machines.

```sh
# Laptop (owner)
loop up --name laptop
loop network create
loop network invite tv
loop network invite agent

# TV stand-in (a supported Mac or Linux machine)
loop up --name tv
loop network join <private-tv-ticket>
loop expose cmd mute --no-args -- /bin/echo muted

# Independent agent machine
loop up --name agent
loop network join <private-agent-ticket>

# Independent agent machine
loop map
loop run tv/mute
```

The example prints `muted`. Real TV control needs a compatible runtime and a command that can control the TV. To test independence, run `loop down` on the laptop and repeat `loop run tv/mute` on the agent.

- Each private ticket works once for one hour. Give it only to the intended device. The owner sets its network name. Members can see device names, public IDs and connection addresses. Each Core data directory supports one network. Membership and invitations have no fixed device count. The signed directory and contact information must fit in a 1 MiB sync message. Upgrade all members before growing past 32 devices because older builds reject larger directories.
- Check `loop network status` for this device's sharing mode and `loop access` for actual grants. Existing networks and older invites keep manual sharing. To opt in, review the members and run `loop network personal` on each device whose tools you want to share. The MCP operation is `loop/network.personal`.
- Use `loop network create --manual` to start with no automatic access. On any device, `loop network share mute,volume` switches to manual sharing and grants only the listed tools to current managed members. Future members receive no tools from that device until you share again. Switching modes invalidates outstanding network invites issued by that device.
- `loop network unshare` turns off automatic sharing and clears network grants on this device. Existing pairwise permissions and individual `loop allow` overrides are separate; running `loop allow <peer>` on a network-managed peer requires explicit `--only` or `--all` to create an individual override. Inspect them with `loop access`. Use `loop revoke <peer>` to block a device locally.
- Run `loop network remove <peer>` on the owner to revoke that device across the network, including individual grants. The owner applies removal immediately. Other members enforce it **when they receive the updated list**. Offline or isolated members may continue using old permissions until they reconnect. Check revisions with `loop network status`.
- Devices exchange signed updates on enrollment, removal, startup and roughly every 30 seconds. They try to reuse their previous UDP ports. In `--no-relay` mode at least one peer address must remain reachable after an address change. Use `loop map --peer tv` for a longer probe if a slow device misses the two-second discovery window.

## Quick Start

### 1. Start the daemon and expose targets on Machine A

```sh
loop up --name workstation
loop expose cmd git --allow-subcmds status,diff,log -- git
loop expose pipe fs-mcp -- npx -y @modelcontextprotocol/server-filesystem /data
loop expose tcp ollama :11434
loop expose list
loop invite
```

### 2. Join from Machine B

```sh
loop join <loop1_ticket> --name laptop
```

### 3. Approve Machine B on Machine A

```sh
loop peers
# Scoped whitelist access:
loop allow laptop --only git,fs-mcp,ollama

# Alternatively, use the verified endpoint ID for your own trusted laptop
loop expose shell
loop allow LAPTOP_ENDPOINT --all
```

### 4. Discover, scope per folder, run commands, or tunnel ports

```sh
loop use workstation/git workstation/fs-mcp workstation/ollama   # writes portable .loop.json
loop map
loop run workstation/git -- status
# Only with the full-access grant above and an explicit folder scope for shell
# loop use workstation/shell
# loop run workstation/shell -- nvidia-smi
loop pipe workstation/fs-mcp                                     # raw stdio stream (no cap/timeout)
loop tunnel workstation/ollama --listen 127.0.0.1:11434
```

### 5. Bridge a remote stdio MCP server (or attach external add-ons)

Bridge a single remote stdio MCP server directly with `loop pipe`:

```json
{
  "mcpServers": {
    "fs": {
      "command": "loop",
      "args": ["pipe", "workstation/fs-mcp"]
    }
  }
}
```

Use [the built-in MCP server](#connect-an-agent) to discover and call multiple targets through one client connection.

### 6. Plug in external hooks (Vault, redaction, approvals, audit logs)

```sh
loop hook add vault-fill --on before_call -- ./my-vault-hook
loop hook add vault-redact --on after_call -- ./my-redact-hook
loop hook list
loop hook disable vault-fill
loop hook enable vault-fill
loop hook remove vault-fill
```

## Hook JSON Contract (Fail-Closed)

- **`before_call` stdin:**
  `{ "stage": "before_call", "peer": "laptop", "peerId": "dev_...", "remote": true, "target": "git", "args": ["status"] }`
- **`before_call` stdout:**
  `{ "allow": true, "args": ["..."], "env": { "API_KEY": "..." } }` or `{ "allow": false, "reason": "Denied" }`
- **`after_call` stdin:**
  `{ "stage": "after_call", "peer": "laptop", "peerId": "dev_...", "remote": true, "target": "git", "args": ["..."], "exitCode": 0, "timedOut": false, "stdout": "...", "stderr": "..." }`
- **`after_call` stdout:**
  `{ "stdout": "...", "stderr": "...", "exitCode": 0 }` (omitted fields stay unchanged; emit `{}` for a no-op)

Any non-zero exit, timeout, empty or invalid JSON, or forbidden environment variable (`LD_*`, `DYLD_*`, `PATH`, `HOME`, shell/runtime injection, git exec, or proxy variables) fails closed. `before_call` hooks also run on pipes and TCP/Unix tunnels (and inject approved env vars into `pipe` processes). `after_call` hooks run on `cmd` and `shell` outputs only—not on raw `pipe`, `tcp`, or `unix` streams (including nested MCP tool responses).

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THREAT_MODEL.md](THREAT_MODEL.md).
