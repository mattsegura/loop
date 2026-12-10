# Changelog

Every release of the Loop open core. Also at https://useloop.sh/changelog.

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
