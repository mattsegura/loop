# Loop

**Run commands and access services across machines.**

An encrypted peer-to-peer connection for remote execution and service access, with explicit permissions.

Loop Core is a single ~11 MB pure-Rust binary powered by [`iroh`](https://iroh.computer) QUIC. Zero Node.js. Zero accounts. Zero pre-written integrations baked into the core.

Connect laptops, workstations, GPU servers, and containers across any NAT with:

- **Cryptographic peer identity:** local `0600` Ed25519 keypair (`device.key`), single-use `loop1_` invite tickets, and instant peer revocation.
- **Default-deny whitelists (and optional open mode):** expose specific commands (`loop expose cmd`), local TCP/Unix ports (`loop expose tcp|unix`), or open command execution (`loop expose shell` for peers granted `loop allow <peer> --all`).
- **Portable folder scopes (`.loop.json`):** commit allow/deny globs inside any repo to scope local discovery and calls to the targets that folder permits.
- **Language-agnostic process hooks (`loop hook`):** attach `before_call` and `after_call` programs in Rust, Go, Python, JS, or bash over stdin/stdout JSON for Vault injection, output redaction, guardrails, or audit logs.

> Looking for the managed web dashboard, OAuth 2.1 MCP gateway, encrypted Vault, Guard PIN approvals, Profiles, Skills, or hosted Memory? Those live separately in **Loop Cloud** ([useloop.sh](https://useloop.sh)).

## Install

Supports **macOS** and **Linux** (`arm64` and `x64`).

**Build from source (Rust 1.82+):**

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
cargo build --release
cp target/release/loop ~/.local/bin/loop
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
loop use workstation/git workstation/ollama   # writes portable .loop.json
loop map
loop run workstation/git -- status
loop run workstation/shell -- nvidia-smi
loop tunnel workstation/ollama --listen 127.0.0.1:11434
```

### 5. Plug in external hooks (Vault, redaction, approvals, MCP, A2A)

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
  `{ "stdout": "...", "stderr": "...", "exitCode": 0 }` (omitted fields stay unchanged)

Any non-zero exit, timeout, invalid JSON, or forbidden OS loader environment variable (`LD_*`, `DYLD_*`, `PATH`, `BASH_ENV`, `ENV`, `IFS`, `GCONV_PATH`, `HOSTALIASES`) fails closed.

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THREAT_MODEL.md](THREAT_MODEL.md).
