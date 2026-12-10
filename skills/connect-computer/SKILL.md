---
name: connect-computer
description: Local machine setup only. Run `loop add` (alias `loop connect`) to sign in via OAuth, link local agents (Claude Code, Antigravity CLI, Codex, Cursor), pair the machine for Loop Connect relay, and register local MCP/CLI tools on Local Loop without modifying other agents' local config files.
---

# Connect This Computer to Loop

*Local machine guide.* Use this workflow when setting up Loop on a developer workstation, linking installed AI agents, pairing a computer for **Loop Connect** relay, or registering local tools into **Local Loop**.

## Golden Rule: Never Delete Local Agent Configs

Registering local MCP servers or CLI tools in Loop is strictly additive. **Never delete, overwrite, or strip existing non-Loop MCP entries or local skills from Claude Code, Antigravity CLI, Codex, Cursor, or any other agent's config files.**

## 1. Sign In & Link Local Agents (`loop add`)

Run one command on this computer (alias: `loop connect`):

```sh
loop add
```

What `loop add` does:
1. Detects installed local agents (**Claude Code**, **Antigravity CLI**, **Codex**, **Cursor**, **Gemini CLI**, and other supported clients).
2. Starts OAuth / device sign-in in your browser (use `loop add --oauth` to write zero-prompt OAuth entries without a static token, or `loop add --claim <CODE>` to claim a single-use agent handoff code directly without browser sign-in).
3. Adds only the `loop` MCP server entry to each selected agent config (saving a backup first and leaving every other MCP entry untouched).
4. Links the `loop` skill into your installed agent apps.

Useful flags:
- `loop add --url https://useloop.sh` — connect local agents to hosted Loop Cloud.
- `loop add --claim <CODE>` — claim a single-use agent handoff code from Loop without browser sign-in.
- `loop add --agents claude-code,codex,cursor,antigravity,gemini` — target specific agents.
- `loop add --profile <id>` — pre-select a Loop Profile.
- `loop add --dry-run` — preview changes before writing anything.

Restart any open agents after connecting so they load Loop.

## 2. Pair for Loop Connect Relay

To pair the relay on this computer with hosted Loop Cloud:

```sh
loop add --pair <CODE>
```

(Or `loop pair <CODE> [--name "MacBook Pro"]` using the pairing code from Loop Cloud: **Agents**, then **Computers**, then **Add a computer**.)

- Pairing links this machine to your Loop Cloud account over an authenticated relay tunnel. Run `loop share <program>` to share a local CLI and `loop shares` to list shared programs.
- The relay of a paired computer starts again at each login (launchd on macOS, systemd of the user on Linux). `loop relay stop` and `loop relay unlink` turn that off.
- Local tools stay running on this computer; if this computer goes offline, remote agents receive a clear offline status and `nextStep` instead of silent errors.

## 3. Register Local MCP & CLI Tools in Local Loop

*`loop_host__*` tools are available only when connected to **Local Loop** (they are not present on Hosted Loop Cloud).* To bring existing local tools into Local Loop without touching any other agent's config files:

1. **Preview safely (read-only):**
   ```js
   loop__run({ tool: "loop_host__discover", arguments: { scope: "all" } })
   ```
   Review the discovered local Connections and Skills with the user.
2. **Import only selected entries (copy-only):**
   ```js
   loop__run({
     tool: "loop_host__import",
     arguments: { scope: "connections", source: "claude-code", keys: ["<exact-discovery-key>"] }
   })
   ```
   Importing copies the selected definitions into Local Loop and moves raw tokens into the encrypted Vault; the original agent config files remain completely untouched.
3. **Add a local `stdio` server or `loop-cli-tool` CLI directly:** For security, agents cannot register arbitrary local `stdio` commands over MCP. Have the owner add them directly in **Local Loop**, with the **+** button (get the exact dashboard link with `loop__handoff({ action: "owner_link", topic: "computers" })`).

## 4. Verify Setup

Run `loop status` in the terminal to verify server health, Loop Connect pairing, linked agents, and the `loop` skill, then run one small read call from a connected agent (for example `loop__search({ type: "connections" })`).
