# Reporting a Loop Core security issue

Please do not put security reports, invite tickets, device keys, tokens or unredacted logs in public issues or pull requests. Contact the maintainer at [sales@useloop.sh](mailto:sales@useloop.sh) with the subject `Loop Core security report` to request a private reporting channel. Do not include secrets in that first message. If GitHub shows **Report a vulnerability** on the repository's Security tab, you can use that private route instead.

In the private report, include the `loop --version` output (or the source commit), OS, the expected and observed behavior, the affected trust boundary, and the smallest sanitized setup that demonstrates the issue. Use disposable identities and placeholders. Do not test someone else's device or service.

This repository covers the local CLI, daemon and release installer. Examples of relevant issues include a peer reaching a target the host did not grant, improper invite handling, unsafe handling of local keys or control sockets, or a failed command check that still permits execution. See the [threat model](THREAT_MODEL.md) for the limits of host grants, caller-side folder filters and trusted hook programs.

Core is not a same-user sandbox or a hosted credential service. For a managed [Loop Cloud](https://useloop.sh) issue, identify the hosted product when contacting the maintainer; do not post customer data here. Report the version you observed rather than assuming the development branch is a released fix.
