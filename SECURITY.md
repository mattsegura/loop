# Security Policy

Loop Core is a standalone pure-Rust encrypted P2P capability pipe (`iroh` QUIC) and default-deny command/port/stdio whitelist.

## Reporting a Vulnerability

Report security issues privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue or pull request for a security bug.

Include the Loop Core version or commit hash, OS and architecture, reproduction steps or a minimal script, and the security boundary violated.

You can expect an acknowledgement within 3 working days and an initial assessment within 10 working days. We will credit you in the release notes unless you prefer to remain anonymous.

## What Is in Scope

- Bypassing peer authentication, invite code expiration/use limits, or directional peer trust (e.g., an unapproved or outbound-only peer invoking inbound targets).
- Bypassing peer revocation, target allowlists (`--only`, `--allow-subcmds`, `--no-args`), or `shell` full-access isolation (`--all`).
- Bypassing Personal Device Network roster signature verification, ownership transfer chain validation, or member removal enforcement (e.g., forged rosters, unauthorized owner handoffs, or removed devices retaining access after syncing).
- Denial-of-service bugs against the daemon control plane (lock starvation, unbounded memory/connection exhaustion, process-group escape past timeout).
- Local privilege escalation or socket/file permission flaws on multi-user hosts (`device.key`, `state.json`, `loop.sock`, fallback socket directories).

## What Is Out of Scope

- Compromise of the same OS user account that owns `device.key` or `loop.sock`. Local CLI flags are not a sandbox against arbitrary local code execution as the same OS user.
- Side effects performed by a binary that the host owner explicitly whitelisted (or granted via `expose shell` + `allow --all`).
- Loop Cloud hosted services (dashboard, OAuth 2.1 gateway, Vault storage, hosted Memory), which live outside this repository.

## Supported Versions

Security fixes ship on the latest release on `main`.
