<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/loop-infinity-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/loop-infinity-light.svg" />
    <img alt="Loop" src="assets/loop-infinity-dark.svg" width="160" />
  </picture>
</p>

# Loop

Loop connects your agents to your apps and your computers. You choose what each one can use.

<p align="center">
  <img src="assets/readme/hero.png" width="100%" alt="Your agents, on every computer. Loop links your computers, even when they are far apart. A map shows Loop linking three computers: laptop runs the Claude and Codex agents, studio shares only git, ollama and files, and gpu-box is offline until it starts Loop again." />
</p>

Share what is already on your computers with your agents: programs that you run in a terminal, MCP apps that run as programs, and services on your computer. It works even when your computers are far apart, over an encrypted link built on [`iroh`](https://iroh.computer). Loop is one standalone program written in Rust. It does not need Node.js.

Your unrestricted agents can use a paired computer before you add any apps. For example, ask ChatGPT to find a PDF in Downloads and open it in Preview on your Mac. Add commands, services and other apps once to make their actions available across your Loop.

Use Loop from the command line, automate it in `--json` mode with `loop schema`, link your own computers, share only the actions you choose with one person at a time (everything else stays blocked), or sign in to your Loop account.

## How it works

<p align="center">
  <img src="assets/readme/how-it-works.png" width="100%" alt="How it works in three steps. 1: Claude on your laptop asks to run git status on studio. 2: Loop checks your list; git is allowed and everything else is locked. 3: studio runs git and the answer goes back to Claude. Access is locked until you share it, can run out, is encrypted end to end, and can be stopped at any time." />
</p>

## Getting started

<p align="center">
  <img src="assets/readme/get-started.png" width="100%" alt="Connect your computers by ticket. Add git on studio with loop add git --allow-subcmds status. Use it on laptop with loop use git -- status." />
</p>

Install `loop` and the agent skill (macOS and Linux, `arm64` and `x64`):

```sh
curl -fsSL https://useloop.sh/install | sh
```

Or install with Homebrew:

```sh
brew install mattsegura/tap/loop
```

Update in place anytime with `loop update` (or `brew upgrade mattsegura/tap/loop`).

<details>
<summary>Build from source with stable Rust</summary>

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
cargo build --locked --release
mkdir -p "$HOME/.local/bin"
cp target/release/loop "$HOME/.local/bin/"
```

</details>

## Use as an agent plugin

Adding the plugin connects your agent to Loop with one click (`https://useloop.sh/mcp`). You do not need to install anything on this computer to sign in:

```sh
# Claude Code
claude mcp add --transport http loop https://useloop.sh/mcp

# Codex
codex mcp add loop --url https://useloop.sh/mcp
codex mcp login loop
```

Or load this repo directly as a plugin in Codex or Claude Code (it uses [`.mcp.json`](.mcp.json) to sign you in automatically):

```sh
# Codex
codex plugin marketplace add https://github.com/mattsegura/loop
codex plugin add loop@loop

# Claude Code
claude --plugin-dir "$PWD"
```

<details>
<summary>On this computer only (no account)</summary>

To use Loop without an account, point a trusted local agent at `loop mcp`. By default it gets the computer tools below and the apps you add. You can limit an agent to selected apps or individual actions.

```sh
loop up --name studio
loop add git --allow-subcmds status,diff,log
loop add ollama :11434
loop add fs --mcp -- npx -y @modelcontextprotocol/server-filesystem /data

# Optional: narrow or block a specific agent anytime
loop agents add untrusted --only git --ttl 1h
loop agents revoke untrusted
loop agents allow untrusted
```

```json
{
  "mcpServers": {
    "loop": {
      "command": "loop",
      "args": ["mcp"]
    }
  }
}
```

</details>

## Try v6 on staging

The staging installer puts `loop-staging` in `~/.local/bin` and keeps its files under `~/.local/share/loop-staging/data`. Use a test account and sample apps. You do not need to add a real computer to your account.

```sh
curl -fsSL https://staging.useloop.sh/install | sh
loop-staging login
loop-staging network status
loop-staging add greeting --no-args -- /bin/echo hello
```

On the first computer, approve adding it and wait for your network to appear. On a second computer, install again and sign in to the same staging account. Once both are added, `loop-staging list` and `loop-staging use greeting` work there. The computer that owns the network must be on when you add a new computer. If your account does not support adding computers, or you say no, use the invite code steps below.

Connect an agent in the cloud to `https://staging.useloop.sh/mcp` with that test account. Look for this computer, then call `find_actions` and `run_action`. Each computer shares only its own supported apps. Use `loop-staging agents add hosted --only greeting --replace` to limit what the cloud can use on this computer, or `loop-staging agents revoke hosted` to block it. Signing out stops the link. Use `network remove` on the owner’s computer to take a trusted computer out of your network.

## Connect your computers

<p align="center">
  <img src="assets/readme/connect.png" width="100%" alt="Two ways to connect. My Loop is for computers you own: only computers you add can join, each one can use what the others share, and they stay linked when your main computer is off. 1-to-1 sharing is for a friend: they get only the tools you pick, such as git for 1 hour, while files and shell stay locked, and you can take access back at any time." />
</p>

### In the loop — My Loop (full access)

For your own computers that you trust. The computer that owns the network signs the list of computers. Once a computer is added, it can see and use everything added anywhere in your Loop, now and later, and it stays linked even when the owner’s computer is off.

```sh
# Owner machine
loop up --name laptop
loop network create
loop network invite studio

# Second machine you own
loop up --name studio
loop network join <loopnet1_ticket>
loop list
```

Limit what a computer shares with `loop network share <t1,t2>` or `loop network unshare`. Give full **In the loop** access again with `loop network share --all`. Remove a computer from your network with `loop network remove <peer>`.

### Selected access — share with a person you choose

For another person, another agent, or a computer that is not yours. A person you choose starts with access to **nothing**, until you share specific items with `--only`. You can take access back at any time with `--none` or `revoke`. `loop join` goes one way: the computer that joins can use what you share, but you cannot use what is on it.

```sh
# Host
loop invite [--auto-allow --only git --grant-ttl 1h]

# Guest
loop join <loop1_ticket> --name guest

# Host shares or withdraws explicit items
loop peers
loop allow guest --only git --ttl 1h
loop allow guest --none
loop revoke guest
```

## Add anything to Loop

<p align="center">
  <img src="assets/readme/primitives.png" width="100%" alt="Five kinds of things you can share. cmd runs a command, like git status. pipe talks to a program that stays open, like an MCP server. tcp opens a local app port, like ollama on port 11434. unix uses a socket, like docker.sock. shell is a full terminal, for trusted computers only." />
</p>

Add anything that is on a computer with **`loop add`**. Loop works out whether it is a program, a service on this computer, or a service file, and links all of them the same secure way. See everything in your Loop (including items on computers that are off now) with **`loop list`** (`--local` for this computer only), and use any item with **`loop use <name>`** (or `<computer>/<name>` when two computers have the same name):

| What you're adding | Add it on the computer that has it (`loop add`) | Use it from any of your computers (`loop use` / `loop mcp`) |
| --- | --- | --- |
| Program | `loop add git [--allow-subcmds status,diff]` | `loop use git -- status` |
| MCP app (runs as a program) | `loop add fs --mcp [--allow-actions read_file,list_directory] -- npx -y @modelcontextprotocol/server-filesystem /data` | `loop use fs` or `run` in `loop mcp` |
| Service on this computer (port) | `loop add ollama :11434` | `loop use ollama` or HTTP `run` in `loop mcp` |
| Service file (Unix socket) | `loop add docker /var/run/docker.sock` | `loop use docker` or HTTP `run` in `loop mcp` |
| Data stream | `loop add cat --pipe -- /bin/cat` | `loop use cat` |
| Full access to this computer (trusted only) | `loop add --shell` | `loop use --pty studio/shell -- bash` |

Remove local items with `loop remove <name>`.

## What `loop mcp` gives your agent

`loop mcp [--agent <name>]` exposes the apps you explicitly added to Loop (excluding raw `shell`). To limit hosted agents on this computer, run `loop agents add hosted --only git:status --replace`, or `loop agents revoke hosted` to stop access.

| Name | What it does |
| --- | --- |
| `status` | Check sign-in, Loop readiness, your computers (including offline ones), and this agent’s access |
| `find_apps` | Search your apps and their actions across computers |
| `get_app` | Inspect one app and list the actions you can run on it |
| `run` | Run an action on an app, run a command, or send an HTTP request to a service on a computer |

## Automation and help for agents

```sh
loop schema                         # JSON command catalog
loop --json inventory
loop --json search git
loop --json inspect studio/git
loop --json use --dry-run studio/git -- status
loop --json use --no-input --timeout 30 --operation-id job-42 studio/git -- status
```

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THREAT_MODEL.md](THREAT_MODEL.md).
