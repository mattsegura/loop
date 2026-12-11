# Loop

**One encrypted peer-to-peer capability pipe. Plug in anything.**

Loop Core is a pure-Rust binary powered by [`iroh`](https://iroh.computer) QUIC. Zero Node.js. Zero accounts. Zero AI or SaaS integrations baked into the daemon.

Connect laptops, workstations, GPU servers, and containers across any NAT with:
- **Cryptographic peer identity & directional trust:** local `0600` Ed25519 keypair (`device.key`), single-use `loop1_` invite tickets, directional trust (`loop join` enables outbound calls without exposing your local targets back), and instant peer revocation (closing sockets and cancelling running commands).
- **Default-deny whitelists (and optional open mode):** expose specific commands (`loop expose cmd`), long-lived stdio streams (`loop expose pipe`), local TCP/Unix ports (`loop expose tcp|unix`), or open command execution (`loop expose shell` for peers granted `loop allow <peer> --all`).
- **Portable folder scopes (`.loop.json`):** commit allow/deny globs inside a workspace to filter what local callers see and invoke (host-side whitelists remain the security boundary).
- **Language-agnostic process hooks (`loop hook`):** attach fail-closed `before_call` (commands, pipes, and tunnels) and `after_call` (command output) programs in Rust, Go, Python, JS, or bash over stdin/stdout JSON for Vault injection, output redaction, guardrails, or audit logs.
- **Thin standalone MCP adapter (`loop-mcp`):** optional companion binary that exposes a constant 3-tool surface (`loop_search`, `loop_inspect`, `loop_run`) over `loop.sock` for `cmd`, `shell`, and lazily pooled `pipe` stdio MCP servers — zero Cloud or Node.js dependency.

> Looking for the managed web dashboard, OAuth 2.1 MCP gateway, encrypted Vault, Guard PIN approvals, Profiles, Skills, or hosted Memory? Those live separately in **Loop Cloud** ([useloop.sh](https://useloop.sh)).

## Install

Supports **macOS** and **Linux** (`arm64` and `x64`).

**Build from source (Rust 1.82+):**

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
cargo build --release
cp target/release/loop target/release/loop-mcp ~/.local/bin/
```

**Homebrew (macOS & Linux):**

```sh
brew install mattsegura/tap/loop
```

**One-line installer (macOS & Linux, SHA-256 verified):**

```sh
curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh
```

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
loop allow laptop --only git,ollama

# Or trusted full-access mode (required for `loop expose shell`):
loop expose shell
loop allow laptop --all
```

### 4. Discover, scope per folder, run commands, or tunnel ports

```sh
loop use workstation/git workstation/fs-mcp workstation/ollama   # writes portable .loop.json
loop map
loop run workstation/git -- status
loop run workstation/shell -- nvidia-smi
loop pipe workstation/fs-mcp                                     # raw stdio stream (no cap/timeout)
loop tunnel workstation/ollama --listen 127.0.0.1:11434
```

### 5. Plug any MCP client into `core/` (zero Cloud, zero Node.js)

Add **one** `loop-mcp` entry to any agent. It exposes a fixed 3-tool surface (`loop_search`, `loop_inspect`, `loop_run`) that scales to dozens of `cmd`, `shell`, and `pipe` stdio MCP targets without flooding the context window (with lazy session pooling, live `.loop.json` checks, per-call timeouts, and 48 KiB result spilling):

```json
{
  "mcpServers": {
    "loop": {
      "command": "loop-mcp"
    }
  }
}
```

You can also bridge a single remote stdio MCP server directly with `"command": "loop", "args": ["pipe", "workstation/fs-mcp"]`.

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

Any non-zero exit, timeout, empty or invalid JSON, or forbidden environment variable (`LD_*`, `DYLD_*`, `PATH`, `HOME`, shell/runtime injection, git exec, or proxy variables) fails closed. `before_call` hooks also run on pipes and TCP/Unix tunnels (and inject approved env vars into `pipe` processes).

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THREAT_MODEL.md](THREAT_MODEL.md).
