# Loop: the vision and the architecture, from first principles

Decision, 2026-12-10. Owner: Matt Segura. This is the one page that says what Loop is, why it is built the way it is, and how the landing page explains it. When the product, the landing page and this page disagree, fix whichever one is wrong. Revisit it when one of the invariants below stops being true.

## The one sentence

**Everything your agents need. Connected once.** Tools, keys, skills and memory for every agent, on any computer.

The longer version: MCP servers, apps, APIs, CLIs, keys, skills and memory live in Loop. Connect any agent on any computer and it can use all of it, even a tool that runs on your other machine. Loop Cloud is the computer that is always on, so it all stays reachable. Keys can live in Loop's Vault or stay in 1Password; memory can live in Loop or in a provider like Mem0, Supermemory or Obsidian. Your keys never leave Loop.

Why not "apps": what an agent needs is wider than apps. It is any connection (MCP server, API, CLI, a tool on a computer), the credentials behind it, and the skills and memory that tell it how you work. Loop is the routing layer for all of it, across agents and across computers.

Tagline: *One home for every AI agent.*

## The problem, from first principles

An AI agent is only as useful as what it can act on. Today every agent (Claude Code, Codex, Cursor, Gemini CLI, ChatGPT, a bot) is an island. To let it act, you set up each app inside each agent. That has three costs, and all three grow with *agents × tools*:

| Cost | Without Loop | With Loop |
| --- | --- | --- |
| Setup | Every app is configured in every agent: 4 agents × 5 tools = 20 setups. A new agent repeats all of them. | Every app once and every agent once: 4 + 5 = 9 steps. The tenth agent is one step. |
| Secrets | API keys and tokens are pasted into each agent's config file, in plain text, on every machine. | Keys live in one encrypted Vault. Loop makes the call; the agent gets the result, never the key. |
| Context | Each agent loads every tool schema of every server into every chat, and re-learns your rules each time. | Each agent sees a small fixed set of Loop tools and searches for the one it needs. Skills and notes are shared. |

Turning *agents × tools* into *agents + tools* is the whole product. Every feature either removes one of those three costs or makes the shared layer safe to trust.

## The model

```
 Your agents                Loop (one MCP server: https://useloop.sh/mcp)                 Your apps
 ───────────                ──────────────────────────────────────────────                ─────────
 Claude Code  ─┐   1 Surface    loop__search · inspect · run · write · handoff · resume   ┌─ Hubs (Composio, treg)
 Codex         │   2 Policy     Profiles, per-agent grants, Allow / Ask / Guard, Activity  ├─ Remote MCP servers
 Cursor        ├─▶ 3 Routing    Capability Map, Job Defaults, Mount / Yield, Accounts   ─▶├─ OpenAPI / GraphQL / REST
 Gemini CLI    │   4 Vault      {{vault:KEY}} filled in at run time, redacted on the way out├─ CLIs and stdio MCP on
 any MCP agent ┘   5 Knowledge  Skills (SKILL.md) and Memory (Markdown notes)              └─ your computers (Loop Connect)
```

One call, end to end: the agent calls `loop__run` → Loop checks the agent's grants and the approval rule → Loop picks the account and the place it runs → Loop fills in the key and calls the tool → the result comes back redacted, and the call is written to Activity.

## Invariants (why this scales)

These are the rules the design keeps. They are what make Loop work at 2 apps and at 2,000.

1. **The agent's surface is constant.** Agents see the same few Loop tools no matter how many apps are connected, plus a Memory index capped under 200 lines. Discovery is search, not a dump of schemas. A bigger catalog makes search better, never the prompt longer.
2. **Add once.** An app is connected once per workspace and an agent connects once. Nothing is configured per agent-and-app pair.
3. **Keys never cross the boundary.** Secrets are referenced as `{{vault:KEY}}`, filled in at execution, and redacted from outputs, errors and logs. Only the signed-in owner on the Loop web page can reveal a value or lift a Guard.
4. **Authorization happens at execution.** Seeing a tool is not permission to call it. The strictest rule wins, and Mount or Yield never widens access (see `gateway-foundation.md`).
5. **One writer per workspace.** Scale by adding workspaces and shards, not by putting two processes on one workspace (see `gateway-foundation.md` and `production-fly-and-sharding.md`).
6. **Bring your own accounts.** Users connect their own providers, including their own Composio account. Loop does not resell or bill provider usage.
7. **Local stays local.** A tool on your computer runs on your computer. When that computer is offline, agents get an explicit offline status and a next step instead of a silent failure.

## How we explain it (landing page order)

The landing page follows the same order a new visitor's questions come in. Each section maps to one part of this page.

| Visitor's question | Landing section | Source here |
| --- | --- | --- |
| What is it? (5 seconds) | Hero: the one sentence, plus a picture of agents on different computers → Loop → everything they use | The one sentence, the model |
| Why would I need it? | Why Loop: without Loop vs with Loop, agents × apps becomes agents + apps | The problem |
| What do I get? | What Loop does: five outcomes, each tagged with the Loop part that delivers it | Layers 1–5 |
| How do I use it? | How it works: create your Loop, add your apps, connect your agents, then just ask (a real example run) | One call, end to end |
| Can I trust it with my keys? | Your keys stay yours | Invariants 3 and 4 |
| What does it cost? | Pricing: Loop free (hosted hub and all your own computers), Loop Cloud $12 a month (coming soon), Local free | Pricing |

The five outcomes, outcome first and the Loop part second:

1. Connect once, use from any agent (Connections)
2. Agents never see your keys (Vault and approvals)
3. The right tools for each job (Profiles)
4. Teach it once, every agent knows (Skills)
5. Context that follows you (Memory)

Copy rules: lead with what the user gets, then name the Loop part. Claim only what the code does today. "Coming soon" stays labeled as such (Team).

## Pricing

Decision, 2026-12-10 (Matt). Charge for what costs real money and what people cannot easily do alone: a computer that is always on. Everything else is free.

- **Loop, free.** The hosted hub at useloop.sh: every agent, connection, key, skill and memory, plus pairing all of your own computers (Loop Connect). Your computers' tools work while those computers are on.
- **Loop Cloud, $12 a month (coming soon).** A computer in the cloud that Loop runs for you, always on. Put your agents, CLIs and MCP servers there. It pairs like any other computer, so nothing about the model changes; you just don't own the machine.
- **Local, free.** Open source (AGPL-3.0), on your own computer.

## Not true yet

- Loop Cloud (the always-on computer) is not built; it is a waitlist.

- Team (many people on one Loop with one bill) is a waitlist, not a product.
- One workspace is one writer; there is no multi-writer workspace.
