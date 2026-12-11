# Threat Model

Loop is an open-source, peer-to-peer CLI and MCP capability pipe for AI agents. This document defines the security boundaries enforced by Loop Core and aligns with [SECURITY.md](SECURITY.md).

## Trust actors

| Actor | Authentication | Trust boundary and privileges |
| --- | --- | --- |
| **Machine Owner** | Local OS user owning `0600` files in `~/.loop/connect` (`connect.sock`, `device.key`, Vault) | Controls exposed MCP servers, A2A agents, CLI commands, peer admission/revocation, Vault secrets, and call approvals on this machine. |
| **Local Agent** | Local process connecting over the user-owned `0600` Unix socket (`connect.sock`) | Discovers and invokes allowed local and remote capabilities. Never reads raw Vault secret values, expands its own grants, or bypasses owner approvals. |
| **Paired Peer** | Ed25519 device identity + signed short-TTL grant (`SignedGrant`) | Invokes only capabilities permitted by peer ACLs (`allow --only`) and `remoteAccess` mode (`local_only`, `ask_approval`, `remote_auto`). Can be revoked immediately (`loop revoke <deviceId>`). |
| **Upstream Tool / Agent** | Untrusted external MCP server, A2A agent, or CLI output | Treated as untrusted even after being exposed. Output and error payloads pass through Vault redaction before returning to any caller. |
| **Relay (Fallback)** | Untrusted transport forwarder | Carries only end-to-end encrypted ciphertext (`EncryptedMux` / `iroh` QUIC). Cannot inspect arguments, responses, or Vault secrets. |

## Core security guarantees

- **End-to-end encrypted P2P streams**: Every device generates an Ed25519 keypair (`device.key`, POSIX mode `0600`). Streams use `iroh` QUIC (direct NAT hole-punching) or `EncryptedMux` (Ed25519 + X25519 + AES-256-GCM) over direct LAN TCP or stateless E2E relay fallback.
- **Short-TTL cryptographic grants**: Standing peer grants expire in 10 minutes, attenuated call grants expire in 60 seconds, and channel binding + replay protection prevent token reuse across peers or connections.
- **Zero-exposure local Vault**: Vault entries are encrypted at rest with AES-256-GCM (`vault.json`). Agents pass `{{vault:KEY}}` placeholders and never read raw secret values. Loop substitutes secrets only on the host at execution time, blocks internal `__`-prefixed keys, and redacts raw, JSON-escaped, URL-encoded, and Base64-encoded secret forms from all outputs and logs.
- **Fail-closed approval pipeline**: Every remote capability enforces `local_only`, `ask_approval`, or `remote_auto`. Restricted calls pause and return an explicit approval ID for the host owner (`loop approve <id>` / `loop deny <id>`).
- **Verified release binaries**: `install.sh` and `loop install-binary` require HTTPS downloads, enforce size limits, and verify SHA-256 checksums using constant-time comparison (`timingSafeEqual`) before writing files to disk.

## Explicit out-of-scope items

- **Local OS-user compromise**: A process or user that already has shell access as the same OS user owns `~/.loop/connect`. Loop does not act as an OS sandbox against arbitrary code running as the owner.
- **Compromised upstream services**: Bugs inside third-party MCP servers or remote A2A agents themselves, outside Loop's secret-redaction and approval boundaries.

Report suspected vulnerabilities privately through GitHub Security Advisories as described in [SECURITY.md](SECURITY.md).
