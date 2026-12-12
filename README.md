# Loop

**One encrypted peer-to-peer capability pipe. Plug in anything.**

Loop runs on your devices. The CLI, terminal dashboard and local MCP server share one Rust executable. Each device manages its own identity, permissions and approvals. Pairing, discovery, command execution and revocation work without a Loop account or Loop Cloud.

## Install

Open Terminal on a Mac or 64-bit Linux machine and paste this command to install Loop (including the `loop-cloud` sign-in companion when Node.js 22.13+ is installed).

```sh
curl -fsSL https://useloop.sh/install | sh
```

The [installer](install.sh) selects the current ARM64 or x64 release, checks its SHA-256 digest and installs into `~/.local/bin`. It needs no administrator password.

- **Sign in and connect your agents.** Run `loop login` to connect this computer, its personal Loop tools (`cmd`, `pipe`, `tcp`, `unix`) and your local agents to your Loop account (`https://useloop.sh/mcp`). Any personal agent signed in to your account on another computer can then call those tools while `shell` and `--manual` tools stay private.
- **Open the terminal dashboard.** Run `loop` (or `"$HOME/.local/bin/loop"` if `~/.local/bin` is outside your PATH). Run `loop ui --demo` to explore offline.
- **Pair devices directly (no account).** On the host, press `s` to start, `i` to invite and `c` to copy. On the other device, press `J`, paste and press Enter. See the [quick start](#quick-start) for individual grants.
- **Connect an agent locally.** Use [the local MCP server](#connect-an-agent) by running `loop mcp`.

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

Use `loop ui --supported-devices` to check platform support, `loop ui --once` to print a plain-text snapshot, or `loop ui --tab map` to open the connection map. See `loop ui --help` for the other options.

| Key | Action |
| --- | --- |
| `1`–`6` or Tab | Overview, Devices, Targets, Hooks, Logs, Connection map |
| ↑ / ↓ or `j` / `k` | Select a device or scroll a list |
| Ctrl+K or `:` | Search commands. Press Enter to run one. |
| `s` / `D` | Start Loop or confirm shutdown |
| `i` / `J` | Create a one-use invite or paste a ticket to join |
| `a` / `x` | Confirm standard access or revoke the selected device |
| `P` | Review a pending MCP change, read all pages with → and approve once with `y` or deny with `n` |
| `t` / `v` / `?` | Cycle Tide, Ember and Paper themes, check device support, or show help |
| `q` | Quit the dashboard and leave Loop running |

To pair two devices, start Loop on the first device, press `i`, then `c` to copy the private ticket. On the other device press `J`, paste the ticket, and press Enter. The ticket expires after one hour. Review the pending peer on the first device before granting access. For access to specific targets only, use `loop allow <peer> --only <patterns>`.

The graphs show receive and send rates across active peer connections and the highest selected-path round-trip time (RTT). **Idle** means there is no open connection. The map shows links from this machine and never dials peers just to draw them. Older daemons lack measurements. To enable them, restart with the new binary when it is safe to disconnect active peers.

For an isolated live session use `loop ui --dir "$(mktemp -d)" --no-relay`. Press `D` before leaving to stop that temporary daemon. Regular commands including `loop status`, `loop --json peers` and `loop --help` still work. With redirected input or output, bare `loop` prints help.

## Connect an agent

### Sign in once (recommended)

Run `loop login` on the computer that exposes tools and approve the browser prompt. Then sign in to `https://useloop.sh/mcp` from Muse, Claude Code, Codex, or another MCP client on any computer to see and call your Loop tools. Run `loop login --disconnect` to stop relaying local device tools.

### Local stdio MCP (no account)

Use the same local build for the CLI, dashboard and MCP server. In an MCP client that supports stdio, add one server entry. If the client cannot find `loop` on its PATH, use the absolute path to the executable.

```json
{"mcpServers":{"loop":{"command":"loop","args":["mcp"]}}}
```

The installer also provides `loop-mcp` as a shortcut. If a previous daemon is still running, restart it with the new binary when it is safe to disconnect peers. Reconnect existing MCP clients to load the new tool descriptions.

The server starts Core when the first live call needs it. Initializing the client, listing tools and reading operation schemas work offline. Use `--no-auto-start` to require an existing daemon or `--no-relay` to start in direct-only mode. `--dir` selects the device data directory. `--cwd` selects a workspace for live `.loop.json` checks, including `loop/*`. Restricting a session with `--peer` disables local administration.

| Tool | Example arguments | Result |
| --- | --- | --- |
| `loop_search` | `{"query":"loop/"}` | Built-in operations and their approval requirements |
| `loop_inspect` | `{"type":"operation","target":"loop/target.expose"}` | Accepted arguments for every target kind |
| `loop_run` | `{"target":"loop/device.list"}` | Devices and inbound permissions |
| `loop_run` | `{"target":"loop/device.invite"}` | A pending request, with an approval ID and resume arguments |
| `loop_inspect` | `{"type":"approval","id":"<id>"}` | Current decision in the requesting session |
| `loop_run` | `{"target":"loop/permission.resume","arguments":{"id":"<id>"}}` | The single-use ticket after owner approval |

Changes to devices, networks, targets and hooks require the local owner's approval. Press **P** in the dashboard, or run `loop approvals` to see the proposed change and `loop approvals approve <id>` or `loop approvals deny <id>` to decide. An approval is valid for five minutes from the request and authorizes the saved payload once. The requesting MCP process must stay connected. Restarting Core clears pending approvals. A join ticket is private. Share it only with the intended device. Pairing leaves inbound access pending until the host grants specific targets with `loop/device.allow`.

Management applies to the local device behind each MCP connection. To manage both ends of a pairing, connect the agent to each device's local server or have the other owner complete their side. Remote peers use only the host's authorized targets. Treat any exposed shell, arbitrary command runner or access to the owner’s control socket as equivalent to the owner's privileges. Folder filters are cooperative. Keep privileged targets out of untrusted sessions.

For a command or nested MCP tool, supply a stable `operationId` when retrying could repeat a write. Check `loop_inspect` with `{"type":"receipt","id":"<operationId>"}` before retrying. Use `queue: true` for a command that can wait for an approved provider. `loop/job.list` and `loop/job.cancel` operate in the current workspace.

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

Use `loop add --discover <name>` to look for an interface, `loop access` to see who can use it and `loop doctor <peer>/<target>` to diagnose a missing target. [Walk through adding and verifying a capability, tracking a write, queueing on an always-on controller and transferring or recovering a network](DELEGATION.md).

## Personal device network

Use one invitation per device to let devices find each other. The owner signs the device list and controls enrollment. Once enrolled, members can discover each other's shared targets and call them directly while the owner is offline. Each calling device needs a running Core client or agent. An agent running only on a sleeping laptop cannot issue calls.

Run Core v4.1.0 or later on each machine. For a local build, use `./target/debug/loop` after `cargo build`. Use a separate `--dir` per device if simulating multiple machines.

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
loop network share mute

# Independent agent machine
loop up --name agent
loop network join <private-agent-ticket>
loop network status
loop map
loop run tv/mute
```

The example prints `muted`. Real TV control needs a compatible runtime and a command that can control the TV. To test independence, run `loop down` on the laptop and repeat `loop run tv/mute` on the agent.

- Each private ticket works once for one hour. Give it only to the intended device. The owner sets its network name. Members can see device names, public IDs and connection addresses. Each Core data directory supports one network. Membership and invitations have no fixed device count. The signed directory and contact information must fit in a 1 MiB sync message. Upgrade all members before growing past 32 devices because older builds reject larger directories.
- New network peers start with an empty target list. `loop network share mute,volume` replaces the list for current and future network-managed peers. Use exact exposed names. Replacing or removing a target clears its shared entry. Shell access always requires explicit individual approval.
- `loop network unshare` clears network grants. Existing pairwise permissions and individual `loop allow` overrides are separate; running `loop allow <peer>` on a network-managed peer requires explicit `--only` or `--all` to create an individual override. Inspect them with `loop access`. Use `loop revoke <peer>` to block a device locally.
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

# Or trusted full-access mode (required for `loop expose shell`):
loop expose shell
loop allow laptop --all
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
