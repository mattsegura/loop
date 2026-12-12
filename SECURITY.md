# Security Policy

Loop Core is a standalone pure-Rust encrypted P2P agent pipe (`iroh` QUIC), default-deny command/port whitelist, and fail-closed process hook runner.

## Reporting a Vulnerability

Report security issues privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue or pull request for a security bug.

Include the Loop Core version or commit hash, OS and architecture, reproduction steps or a minimal script, and the security boundary violated.

You can expect an acknowledgement within 3 working days and an initial assessment within 10 working days. We will credit you in the release notes unless you prefer to remain anonymous.

## What Is in Scope

- Bypassing peer authentication, invite code expiration/use limits, or directional peer trust (e.g., an unapproved or outbound-only peer invoking inbound targets).
- Bypassing peer revocation, target allowlists (`--only`, `--allow-subcmds`, `--no-args`), or `shell` full-access isolation (`--all`).
- Bypassing Personal Device Network roster signature verification, ownership transfer chain validation, or member removal enforcement (e.g., forged rosters, unauthorized owner handoffs, or removed devices retaining access after syncing).
- Bypassing the built-in MCP server's local management approval inbox (e.g., session spoofing, approval replay, payload tampering between preview and execution, or self-approval of mutating `loop/*` operations).
- Bypassing fail-closed `before_call` / `after_call` process hooks (for commands or tunnels), leaking unredacted output on hook failure, or bypassing the hook environment filter.
- Denial-of-service bugs against the daemon control plane (lock starvation, unbounded memory/connection exhaustion, process-group escape past timeout).
- Local privilege escalation or socket/file permission flaws on multi-user hosts (`device.key`, `state.json`, `operations.json`, `operations.d/`, `loop.sock`, fallback socket directories).

## What Is Out of Scope

- Compromise of the same OS user account that owns `device.key` or `loop.sock`. Local CLI flags and `.loop.json` are not a sandbox against arbitrary local code execution as the same OS user.
- Side effects performed by a binary that the host owner explicitly whitelisted (or granted via `expose shell` + `allow --all`).
- Loop Cloud hosted services (dashboard, OAuth 2.1 gateway, Vault storage, hosted Memory), which live outside this repository.

## Supported Versions

Security fixes ship on the latest release on `main`.
