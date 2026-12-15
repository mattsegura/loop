# Changelog

Every release of Loop Core.

## Unreleased · 6.0.0

- **Breaking CLI change.** Add a resource with `loop add`, use it with `loop use` and remove it with `loop remove`. The old `expose`, `unexpose`, `run`, `pipe` and `tunnel` commands have been removed. Use `loop add <name> --mcp -- <program>` for MCP servers and `loop use --pty <name> -- <program>` for interactive shells.
- **One inventory.** `loop list` includes cached offline items. `loop list --local` limits the view to this computer. `loop inspect` and `loop use` resolve unique names across My Loop.
- **Two access modes.** Trusted computers get current and future additions. Selected connections start with nothing. Share explicit resources with `--only` and set a lifetime with `--ttl`. Pending invites preserve grant expiry at approval.
- **New computers start full.** A computer joining a trusted network through an invite, own-account sign-in, or auto-enrollment starts with full access even when the owner narrowed the computers already there. Run `loop network share` again to narrow the newcomer.
- **Staging preview.** On a server advertising Core enrollment, `loop login` can pair an eligible computer with the owner's approval. The owner signs membership and approved hosted clients can use the paired computer's local MCP resources. Manual tickets still work without an account.
- **Local MCP.** `loop mcp` discovers supported additions automatically. Restrict or revoke a named profile with `loop agents`. Command arguments, tool kinds, expiration and active grants are checked before use. Use `loop setup` to connect computers and manage sharing.
- **Compatibility.** Legacy login helpers, `login --disconnect`, `invite --ttl-hours`, `map --device` and the v1/v3 state migrators have been removed. Upgrade both ends together and back up older state before upgrading.
- **Reliability.** Sleeping computers no longer block local search indefinitely. Interactive streams release standard input when a process ends. `loop schema` documents the current arguments.

## v5.0.1 · Single CLI install, bundled agent skill, and self-contained `loop login`

_2026-12-12_

- **Removed `loop-cloud` from `PATH`:** `install.sh` now installs only the single `loop` binary and the `loop` agent skill (`~/.agents/skills/loop/SKILL.md`, linked for detected coding agents), and automatically cleans up any legacy `loop-cloud` shim on `PATH`.
- **Self-contained `loop login`:** `loop login` runs its private sign-in helper directly from `~/.loop/app/current/` and sets it up on demand if not yet installed, without exposing a second `loop-cloud` CLI.

## v5.0.0 · Slimmed pure-Rust Loop Core and full-access personal networks

_2026-12-12_

Focused Loop Core down to a lean pure-Rust P2P capability pipe (~9.2k LOC, 8 crates) around two clear trust models: open personal networks (`loop network`) and walled 1-to-1 pairing (`loop invite`/`loop join` + `loop allow`).

- **Full-access personal networks:** Devices added to `loop network` now get full access to all exposed targets automatically. Narrow any device with `loop network share <targets>` or `loop network unshare`, and restore with `loop network share --all`.
- **Major slimdown:** Removed the built-in MCP server (`loop mcp`, `loop approvals`), terminal dashboard (`loop ui`, `ratatui`, `crossterm`), background job queue/receipt ledger (`loop submit`/`jobs`/`receipt`/`cancel`), redundant manifest verbs (`loop add`/`describe`/`verify`/`access`), process hooks (`loop hook`), and `.loop.json` folder scopes (`loop use`).
- **Kept core primitives & sign-in:** All five exposure primitives (`cmd`, `pipe`, `tcp`, `unix`, `shell`), personal device networks, 1-to-1 directional pairing, instant revocation, `loop doctor`, and `loop login`.

## v4.1.1 · Account sign-in (`loop login`) and unified installer

_2026-12-12_

Sign in with one command to connect this computer, its personal Loop tools and your agents to your Loop account.

- Run `loop login` to sign in and make personal device tools available to your signed-in agents on any computer.
- `loop --json map` now includes `loopSide` and `shareMode` so your signed-in personal agents can discover and call exposed commands, pipes and tunnels while keeping `shell` private.
- The installer now sets up the `loop-cloud` sign-in companion alongside `loop` when Node.js 22.13+ is available, without replacing the standalone `loop` binary.

## v4.1.0 · Terminal dashboard, built-in MCP and device networks

_2026-12-12_

One local executable runs the dashboard, command line and MCP server on macOS and Linux. Pair and use devices without a Loop account.

- Run `loop` to start or `loop ui --demo` to explore sample devices. Check compatible systems with `loop ui --supported-devices`.
- Use `loop mcp` for discovery, scoped calls and local management. Review requested changes in the dashboard or with `loop approvals`.
- Invite devices once, choose which tools they can use and revoke access. Upgrade all members before expanding past 32 devices. Membership is bounded by the 1 MiB sync message.
- Submit commands to approved providers, inspect results and page through job history. Tracked IDs prevent duplicate dispatch on the same controller for seven days.
- Loop limits simultaneous work, keeps local permission checks and releases queue capacity when work finishes.

If upgrading from v4.0.0, restart the old daemon when it is safe to disconnect and reconnect existing MCP clients.

## v4.0.0 · Pure-Rust P2P agent pipe (zero Node.js, zero built-in add-ons)

_2026-12-11_

Replaced the Node.js + `loop-net` sidecar stack with a single ~11 MB standalone Rust binary powered by `iroh 1.7` QUIC, default-deny command/port whitelists, portable `.loop.json` scopes, optional trusted open mode, and generic stdin/stdout JSON process hooks.

### New

- Standalone pure-Rust `loop` binary (~11 MB static binary, zero Node.js runtime dependency).
- Generic fail-closed `before_call` and `after_call` process hooks (`loop hook add|list|enable|disable|remove`) in any language over stdin/stdout JSON.
- Optional trusted open mode (`loop expose shell` + `loop allow <peer> --all`) alongside default-deny `cmd`, `tcp`, and `unix` exposure (`loop expose list`) and portable `.loop.json` folder scopes (`loop use`).

### Improved

- Removed all pre-written add-ons (`mcp`, `a2a`, `cmd`), Node.js runtime dependencies, and built-in Vault from Loop Core—everything beyond the encrypted P2P pipe plugs in externally or runs in Loop Cloud.

## v3.0.0 · One-command `loop share` and first-principles slimdown

_2026-12-11_

Added one-command `loop share`, removed ~10,000 lines of leftover gateway, SQLite, and Hermes code, and trimmed duplicate CLI verbs down to the core loop.

### New

- One-command `loop share`. Run `loop share <url-or-command>` on the host to start Loop if needed, expose the capability, and print one single-use expiring join command with owner approval on by default.

### Improved

- Cut ~10,000 lines and removed SQLite and `yaml` dependencies. Replaced leftover gateway policy, vault, installer, and Hermes code with focused local modules while keeping full AES-256-GCM `vault.json` compatibility and multi-encoding secret redaction. Loop now ships with only two npm dependencies.
- Simpler CLI surface. Removed duplicate and extra verbs (`discover`, `install`, `addons`, `reload`, `remove`, `pin`, `unpin`, `pins`, `use`, `metrics`, `rotate-key`) in favor of `share`, `expose`, `unexpose`, `map`, and `call`.

## v2.0.1 · Prebuilt loop-net binaries, Homebrew tap, and loopsh npm package

_2026-12-11_

Fixed release binary packaging for macOS and Linux, added the Homebrew tap formula, and prepared the `loopsh` npm package with automatic verified `loop-net` setup.

### New

- Homebrew tap and `loopsh` npm package. Install Loop with `brew install mattsegura/tap/loop`, `npm install -g loopsh`, or `curl install.sh`.

### Fixed

- Prebuilt macOS and Linux `loop-net` release binaries. Removed the Unix-socket-incompatible Windows target from the `loop-net` release matrix so macOS (`arm64`, `x64`) and Linux (`x64`, `arm64`) binaries attach cleanly to every release.

## v2.0.0 · Loop Core: CLI, MCP, and P2P capability mesh

_2026-12-11_

Loop is now a focused, headless CLI + MCP tool for connecting capabilities across machines over encrypted iroh P2P streams. Dashboard UI and hosted features moved to `useloop`.

### New

- One-command cross-machine connect. Run `loop up`, `loop expose`, and `loop invite` on the host; run one `curl | sh -s -- join <ticket>` command on any Mac or Linux machine to install Loop, download `loop-net`, pair over `iroh` QUIC, and link local agents.
- Top-level CLI commands. Use `loop up`, `expose`, `invite`, `join`, `map`, `call`, `vault`, `approve`, and `doctor` directly (with `loop connect` aliases preserved).

### Improved

- Slim zero-dashboard architecture. Built-in MCP, A2A, and CLI adapters with encrypted local Vault, floor secret redaction, and per-call owner approvals in 3 npm dependencies.

## v1.2.0 · Stronger Vault PIN and agent guards

_2026-12-10_

Tighter Vault PIN checks across the board, live permission checks for every agent, and a simpler computer relay.

### New

- Public app catalog. Browse verified apps at useloop.sh/catalog before you sign in.

### Improved

- Live Vault PIN for Guard secrets. Viewing, copying, changing, or deleting Guard-protected secrets and cards now asks for your PIN each time.
- Confirm before replacing a computer. Connecting a computer shows if it replaces an existing one and waits for your confirmation.
- Live permission checks for every agent. Turning off an agent or narrowing its access stops waiting actions right away, and turning off a parent agent also turns off its child agents.
- Simpler computer relay and CLI help. One connection path for paired computers and one clear help list for every CLI command.

### Fixed

- Stricter secret and approval safety. Missing Vault keys stop calls before anything is sent, outside servers cannot skip Guard, and text approvals reject replies with more than one code.
- Reliable dashboard refresh and sign-in errors. Older page loads never overwrite recent edits, and failed app sign-ins return to the app that started them.

## v1.1.0 · A safer, simpler core

_2026-12-10_

Every agent request now goes through the same safety checks. Hosted Loop is free.

### New

- Hosted Loop is free. Connect agents, pair computers and invite people at no cost.
- Your keys stay hidden. Everything an agent gets back is checked for secrets first.
- One record of everything. Every action is saved in one place.
- Safer paired computers. Each computer signs what it sends.

### Improved

- Agents show up with their own name
- Search suggests an app when nothing you have fits
- Agents are told when Loop is waiting on you
- Composio runs on your own account
- Faster overall

### Fixed

- Home shows the right status
- Signing in on a device keeps its permissions

## v1.0.2 · Better secret hiding

_2026-12-10_

Faster and more accurate at keeping your keys out of answers.

### New

- Apps you haven't approved can't use your Vault

### Improved

- Hiding secrets is faster on long answers
- Secrets inside data are hidden too

### Fixed

- Normal numbers are no longer mistaken for secrets

## v1.0.1 · Fewer tools, more done

_2026-12-10_

Agents do more with less, and you can share Loop.

### New

- Agents use just six tools
- Share Loop with one command
- Loop picks the right profile for the project you're in
- Sign in to apps through your browser

### Improved

- Better search
- Clearer answers for agents
- Stronger security

## v1.0.0 · Loop is open source

_2026-12-09_

Run Loop on your own computer for free.

### New

- First public release
