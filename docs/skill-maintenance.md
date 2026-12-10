# Maintaining Loop's Core Skills

Loop ships exactly **five** bundled skills under `skills/`. They own common gateway decisions, not individual vendor APIs. A direct tool call needs no skill. Keep security enforcement in code, not Markdown, and never add a new bundled skill just because one search failed.

## The 5 Bundled Skills

| Catalog ID | Availability | Responsibility and acceptance case |
| --- | --- | --- |
| `loop` | cloud & local | Entry router (~35–45 lines): native tools for local code/files/git, `loop__search` first for external services/accounts/notes, the 4-tool surface (`loop__search`, `loop__inspect`, `loop__run`, `loop__save`), batch calls with `$from`, safe `signInUrl`/`formUrl`/`approvalId` handling, and pointers to the 4 specialist guides. |
| `connect-tool` | cloud & local | Single capability ladder: connected hubs (Composio, treg) → app of the Loop Catalog (`catalogId`) → remote MCP (OAuth 2.1 / Vault bearer) → OpenAPI/REST with Vault key → local `stdio` or `loop-cli-tool` CLI → repair loop (`sync`, `signInUrl`, `updateKeyUrl`, read verification). Covers multi-account labels (`Personal`/`Work`/`Prod`) and offline computer `nextStep` recovery. |
| `vault-and-approvals` | cloud & local | Zero-exposure credential handling: never echo secrets or save them in Memory/Skills; create-only `action: "capture"` when supplied or omit `data` for one-time `formUrl`; `{{vault:KEY}}` placeholders; Allow, Ask, and Guard approval waits (`waitForApproval`, 50s cap, retry with `approvalId`). |
| `profiles-and-skills` | cloud & local | Clean separation of Memory notes (`<200`-line index, owner-approved pins, per-agent toggle, External mode), Profile instructions (`General` vs. scoped Profiles to prevent context rot), and reusable Skills (`SKILL.md`, one job per skill, update over duplicate, zero local paths). Covers secret-free Profile export. |
| `connect-computer` | host (local only) | Developer machine setup: `loop connect` for OAuth login, linking local agents (Claude Code, Antigravity CLI, Codex, Cursor), pairing for Loop Connect relay, and registering local MCP/CLI tools in Loop without deleting or modifying other agents' local config files. |

Cloud skills are available in both hosted and local Loop workspaces. `connect-computer` is host-only and is not exposed in remote cloud-only sessions.

## Diagnose One Failure Before Changing Any Skill

Freeze the user request, model/version, skill revision, connection inventory, Profile/grants, starting records, and expected observable outcome. Capture redacted traces of the actual queries, shortlist and ranks, loaded guide, tool calls/arguments/results, and final readback using synthetic data and reset state.

| Controlled replay check | What the evidence means | Change first |
| --- | --- | --- |
| Is the expected capability present, healthy, and authorized? | Missing, down, yielded, or denied is a readiness/policy condition; a truthful refusal is success. | Connection, Mount/Yield setting, or grant — never widen access to improve a score. |
| Call the tool directly with verified inputs and inspect state. Can its schema express the operation? | Missing primitive or unrepresentable input is a tool-design gap; valid call with wrong state is an upstream/bridge bug. | Tool contract or connector implementation. |
| Keep catalog and search fixed. Compare the original query with a clean single-job query. | If only the clean query works, improve query framing. If both fail, inspect Capability Map / Job Default ranking. | Query framing, Capability Map, or search ranker. |
| Supply the same tools directly. Compare current skill, revised skill, and no skill on reset fixtures. | Change a skill only when revised instructions demonstrably fix the trace and outcome without regressions. | Skill wording, discovery trigger, or agent execution. |
| Read final state independently, including unchanged bystanders. | A receipt alone does not prove the intended outcome. | Verification step or false-completion guard. |

## Release and Upkeep

- Every bundled skill must have valid YAML frontmatter (`name`, `description`), stay concise for progressive disclosure, and never reference removed features or secrets.
- `skills/loop/SKILL.md` stays short (~35–45 lines) so it fits cleanly in every client's prompt budget and passes frontmatter validation.
- Use isolated fake upstreams and real Loop handlers (`test/skills.test.mjs`, `test/mcp-skills.test.mjs`, `test/skills-agentskills-spec.test.mjs`, `test/plugin-bundle.test.mjs`).
- Never ship an unauthorized write, secret leak, false completion, or wrong-target mutation.
