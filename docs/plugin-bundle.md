# The Loop Plugin

This repository is also a plugin for Claude Code and Codex. One install gives an agent app two things: the hosted Loop MCP server and Loop's 5 core Skills. For local Loop, self-hosted deployments, or agent apps without plugins, use `loop connect` (or `scripts/connect-agents.mjs`, served at `/connect.mjs`).

## Bundle Files

| File | Who reads it | What it holds |
| --- | --- | --- |
| `.claude-plugin/plugin.json` | Claude Code | Plugin name, version, and description. |
| `.claude-plugin/marketplace.json` | Claude Code | Single-plugin marketplace pointing at this folder (`"source": "./"`). |
| `.codex-plugin/plugin.json` | Codex | Same metadata plus paths for Skills and MCP config. |
| `.agents/plugins/marketplace.json` | Codex | Single-plugin marketplace pointing at this folder. |
| `.mcp.json` | Claude Code and Codex | Hosted Loop endpoint (`https://useloop.sh/mcp`) with no key. |
| `skills/` | Claude Code and Codex | The 5 core Loop Skills (`loop`, `connect-tool`, `vault-and-approvals`, `profiles-and-skills`, `connect-computer`). |

## No Secret in the Bundle

`.mcp.json` holds only the hosted Loop URL. Each agent signs in via OAuth 2.1 and keeps its own token:

- **Claude Code:** run `/mcp`, pick `loop`, then **Authenticate**.
- **Codex:** run `codex mcp login loop`.

Never put a header, token, or key variable in any bundle file (`test/plugin-bundle.test.mjs` fails if one is present).

## Install

**Claude Code:**

```sh
claude plugin marketplace add <repository URL or local path>
claude plugin install loop@loop
```

**Codex:**

```sh
codex plugin marketplace add <repository URL or local path>
codex plugin add loop@loop
codex mcp login loop
```

## Local or Self-Hosted Loop

The plugin targets hosted Loop (`https://useloop.sh/mcp`). For a Local Loop or self-hosted server, run `loop connect` (or the connect script) instead — it configures only the `loop` entry without deleting or modifying any other local MCP entries in your agent configs, and links the `loop` skill:

```sh
loop connect --url https://<your-loop>
# or without Loop CLI installed:
curl -fsSL https://<your-loop>/connect.mjs | node -
```

Use either the plugin or `loop connect` in a given agent app, not both, to avoid duplicate `loop` server entries.

## Notes

- When opening this repository in Claude Code, decline the repo-scoped `.mcp.json` prompt if you do not want this checkout to point at hosted Loop.
- Loop does not offer its own plugin entry as an importable Connection (`lib/importers.mjs`).

## Verify the Bundle

```sh
node --test test/plugin-bundle.test.mjs
claude plugin validate .
```
