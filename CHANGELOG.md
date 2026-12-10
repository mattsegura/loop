# Changelog

Every release of the Loop open core. Also at https://useloop.sh/changelog.

## v1.1.0 · Five Gates, One Ledger

_2026-12-10_

Loop's core was rebuilt from first principles. Every agent call now passes the same five gates: Front Desk (who is asking), Intake Desk (what it writes), Safety Board (what it may do), Sealed Courier (signed relay) and Exit Scanner (no secret gets out). All of it lands in one ledger. Hosted Loop is also free now.

### New

- One ledger for everything. A row-level SQLite ledger per workspace with a bounded connection pool replaces scattered state.
- One exit for secrets. Every MCP answer leaves through a single redaction boundary with a two-tier floor, so a Vault value cannot slip out by another path.
- Signed relay envelopes. Each paired computer signs what it relays, and catalog sync survives deletes without bringing old apps back.
- Hosted Loop is free. No paywall on /mcp, pairing or invites. Loop Cloud, the always-on computer, has a waitlist.

### Improved

- Agents name themselves. A new agent takes the name it gives at sign-in. A name you chose is never changed.
- Search finds the app for the job. When no connected tool fits, search suggests up to three Catalog apps with the call that adds them.
- Waiting is not failing. A sign-in an agent waits on comes back as needs_user with the next step, and paused calls show up in status.
- Composio stays on your own account. Loop no longer runs a managed Composio. Agents still add a hub app in one call.
- Faster gateway. O(1) credential lookups, a warm catalog cache and no repeat redaction on built-in tool lists.

### Fixed

- Honest Home status, agent presence and settings wording
- Device sign-in keeps the tool grants you gave it

### Under the hood

- Unified Principal, route table and one typed write gate behind every route
- Test teardown retries temp-folder removal, so a late write cannot fail a run

## v1.0.2 · Faster, stricter secret masking

_2026-12-10_

The Vault redactor now reads each response once, whatever its size, and masks secrets inside JSON before anything else.

### New

- Apps you have not approved can no longer read from the Vault

### Improved

- Secret masking decodes first and scans each response once (Aho-Corasick), so long outputs stay fast
- JSON-first masking: secrets inside JSON values are hidden before the text pass

### Fixed

- Short numeric secrets are matched as whole tokens, so ordinary numbers are left alone

## v1.0.1 · Six tools, a thin relay and loop share

_2026-12-10_

The first sync after launch brings the smaller MCP surface, the paired relay and a lot of hardening.

### New

- MCP v2: every agent works through six tools
- Thin paired relay and the loop share command
- Profiles switch on their own based on the repo an agent works in
- Login service for apps that sign in with a browser

### Improved

- Search understands word stems and app aliases
- Agent experience rounds 1 to 3: clearer answers and next steps for agents
- Security and Vault masking hardening

## v1.0.0 · Loop is open source

_2026-12-09_

The local Loop gateway is public under the GNU AGPL-3.0: one place for your agents to reach your apps, with your keys kept in an encrypted Vault.

### New

- First public release of the Local Loop gateway
