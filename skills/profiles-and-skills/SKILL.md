---
name: profiles-and-skills
description: Keep Loop Memory notes, Profile instructions, and Skills cleanly separated to prevent context rot. Manage Memory modes and pins, scope Connections and Skills to a Profile, and export Profiles with zero secrets.
---

# Profiles, Memory & Skills

Keep each kind of knowledge in its right place so every connected agent stays fast, focused, and free of context rot:

| Store | What belongs here | Where it loads |
| --- | --- | --- |
| **Memory note** | One short cross-agent fact, preference, or decision in Markdown (never secrets). | `<200`-line startup index (`MEMORY.md` style) when Memory is on. |
| **Profile instructions** | Standing rules, role framing, and context for one role, product, or repo. | Active when an agent uses that Profile (`General` is workspace-wide). |
| **Skill (`SKILL.md`)** | One repeatable multi-step workflow: when to trigger, inputs, verified steps, and success check. | Loaded on demand via `loop__search` / `loop__inspect`. |

## Memory Notes

- Call `loop__search({ type: "memory" })` without a query to read the current Profile's `<200`-line Memory index, or pass `query` to search. Read a full note with `loop__inspect({ type: "memory", id })`.
- Save or update a note with `loop__save({ type: "memory", data: { title, content, profile?, kind?, tags?, append? } })` (pass `id` or a stable `key` to update in place; pass `kind` as `fact`, `preference`, `decision`, `project`, or `note`; pass `tags` as a short list of keywords; pass `append: true` to add a dated update without overwriting; pass `profile: "all"` for global facts; omit `profile` to save to the active Profile).
- **Consolidating notes:** When the Memory index approaches 200 lines or holds duplicate notes on the same topic, merge them into one clean note by `key` and delete the obsolete duplicates (`action: "delete"`, `ids: [...]`).
- **Owner-approved pins:** Only the owner approves pins (`pinned: true`), which appear inline in the `<200`-line startup index. Unpinned notes appear as one-line index titles so startup context stays tiny.
- **Memory switch & External mode:**
  - Toggle this agent's own Memory when asked:
    ```js
    loop__save({ type: "agent", action: "memory", data: { memory: "off" } }) // or "on"
    ```
    Turning Memory off stops Loop from sending Memory notes to this agent while keeping its Connections and Skills intact.
  - **Per-scope external memory services:** Workspaces can route `General` or any individual Profile to a connected memory service (such as Hindsight, Mem0, Supermemory, or Obsidian) via `externalProfileConnections` or a Catalog Connect Link with `useAsMemory`, while other Profiles keep built-in Loop Memory. Agents still call the same `loop__search` and `loop__save` tools; if an external memory service is down, saved notes wait in Loop Memory until it recovers.

## Profiles (Preventing Context Rot)

- A **Profile** bundles the exact **Connections**, selected tools, **Skills**, **Profile instructions**, and scoped **Memory notes** for one role or product (for example `Engineering`, `Sales`, or a repository). **General** is the default account-wide view.
- Search profiles with `loop__search({ type: "profiles" })` and inspect one with `loop__inspect({ type: "profile", id })`.
- Switch focus for the current session with `loop__save({ type: "profile", action: "enter", id })` (or `"exit"`). Entering a Profile organizes your session without blocking your native host tools.
- Attach only the Connections and Skills a Profile actually needs so agents are not flooded with unrelated tools:
  ```js
  loop__save({
    type: "profile",
    action: "add_tools",
    id: "engineering",
    data: { connections: ["github", "linear"], tools: [{ connectionId: "slack", toolName: "post_message" }] }
  })
  ```

## Skills (`SKILL.md`)

- **Update before creating:** Always search `loop__search({ type: "skills", query })` first. If a matching user skill exists, update its `id` instead of creating a duplicate. Leave bundled system guides unchanged.
- **One job per skill:** Split cross-profile habits from single-profile runbooks. Keep Loop as the single source of truth instead of writing duplicate copies into local agent folders.
- **Zero local paths, zero secrets:** Never embed secrets (use `{{vault:KEY}}`), absolute machine paths (`/Users/...`, `C:\Users\...`), fixed local ports, or chat history.
  ```js
  loop__save({
    type: "skill",
    id: "release-checklist",
    data: {
      name: "release-checklist",
      description: "When to trigger this workflow and what it produces.",
      profiles: ["engineering"],
      content: "# Release Checklist\n\n1. Verify checks...\n2. ..."
    }
  })
  ```
- After saving, inspect the saved skill, fix any returned `warnings`, and delete multiple obsolete items in one batch via `ids: [...]`.

## Prefer Defaults, Mount/Yield & Child Agents

- **Prefer Defaults:** The owner can map a recurring job to a preferred Connection or tool (for example `"web browser" -> "Aside"` or `"SaaS apps" -> "Composio"`) inside **Profiles** or via `loop defaults`. Loop surfaces active Prefer Defaults in the startup Capability Map and `loop__search` — honor them unless the user explicitly asks for another tool.
- **Mount / Yield:** Each agent can configure per-Connection routing (**Through Loop / Mount** or **App's own / Yield** to the agent's native tool). Yielded Connections stay out of that agent's Capability Map and search results so native tools and Loop tools do not fight.
- **Scoped Child Agents:** When an agent needs to delegate work inside its own existing permissions, create a read-restricted or Profile-scoped child agent (`canManage: false`) with `loop__save({ type: "agent", data: { name, profile?, allowedConnections?, allowedSkills?, ttlMinutes? } })`, and revoke it with `action: "delete"` when done.

## Exporting & Installing a Profile (`loop.profile.v1`, Zero Secrets)

- Before exporting or inviting another agent/person to a Profile (`loop__save({ type: "profile", action: "invite", id, data: { name, kind: "me" | "other" } })`), inspect the Profile to confirm its Connections, Skills, and instructions.
- Never share `General` / `all`.
- **Portable Profile bundles (`loop.profile.v1`):** Export via the Loop dashboard or `loop profile export <id>`. Bundles carry Profile instructions, full Skill content, Job Defaults, approval-policy hints, and non-secret Connection descriptors (`catalog`, `hub`, `remote`, `api`, or `local` program hints). **Raw Vault secrets, OAuth tokens, local commands/paths, computer names, and Memory notes are never included.**
- **Installing a Profile:** Owners install bundles on the Loop dashboard (`#install=...` link) or via `loop profile import <file-or-link>`. An agent can prepare a safe preview with `loop__save({ type: "profile", action: "install", data: { bundle | link } })`, which writes nothing and returns an `installUrl` for the owner to review and confirm in Loop. Recipients sign in to their own accounts and supply their own Vault keys.
