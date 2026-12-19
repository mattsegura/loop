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

> **Just want to connect your AI apps?** Visit **[useloop.sh](https://useloop.sh)** to connect ChatGPT, Claude, Gemini, or Cursor with one click — no terminal needed. Below is **Loop Core**, the standalone Rust CLI and P2P daemon if you want to run it on your own computers.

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

Limit what a computer shares with `loop network share <t1,t2>` or `loop network unshare`. Give full **In the loop** access again with `loop network share --all`. A computer you add afterwards starts with full access even if you narrowed the computers already in the Loop; run `loop network share` again to narrow the newcomer too. Remove a computer from your network with `loop network remove <peer>`.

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

When connected to hosted Loop (`https://useloop.sh/mcp`), the default `code_first` mode exposes two tools: `loop__resolve` and `loop__exec`.

When running `loop mcp [--agent <name>]` locally, it exposes the apps you explicitly added to Loop (excluding raw `shell`) through three tools:

| Name | What it does |
| --- | --- |
| `loop__search` | Find apps and actions. Use `type: "status"` for readiness and access or `type: "next_check"` to compare checks offline. |
| `loop__inspect` | Inspect a computer, app or action and its inputs. |
| `loop__run` | Run an action on an app, run a command, or send an HTTP request to a service on a computer. |

To limit hosted agents on this computer, run `loop agents add hosted --only git:status --replace`, or `loop agents revoke hosted` to stop access. Older builds may advertise `status`, `find_apps`, `get_app` and `run`. Check the active server's action list.

### Continue work with another agent

The local `loop__work` action shares project notes, checks and job progress among trusted agents using the same Loop data directory. A paired computer can advertise `work` and `next_check` to a signed full-owner caller. A restricted profile cannot open shared work. A project ID separates records for convenience. Every full-access caller can read them, so keep different trust boundaries in separate installations.

To try it in the terminal, use `loop work --example | loop work` to list recently updated projects. To find the machine-readable request schema, run `loop schema work`. An agent can send the same JSON directly to the work action.

For example, suppose one agent is preparing a test file and another may need to finish. This example expects exactly the three bytes `abc` and uses a new project with revision 0. Replace the sample path and give the agent a reference digest that was known before work began.

```json
{
  "action": "start", "project": "example", "job": "draft1", "revision": 0,
  "plan": {
    "goal": "Prepare the three-byte fixture", "constraints": ["Keep the file local"],
    "steps": [{"id":"draft", "task":"Prepare the file", "seconds":10}]
  },
  "checks": {
    "draft": {"path":"/tmp/loop-example.txt", "sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
  }
}
```

| Action | What to send and what happens |
| --- | --- |
| `projects`, `recall` | List up to 64 recent project IDs and counts. Recall one `project` for sourced facts, job IDs, saved workflow names and the current revision. |
| `remember`, `forget` | Add or correct a short fact with `key`, `text`, `source` and optional `ttlSeconds` (30 days by default). Forget by `kind` of `fact`, `job` or `workflow` and `key`. Expired facts drop out of recall and are pruned on the next change. |
| `start` | Provide a job ID, a plan of 1–12 steps, optional checks and an optional fixed `deadlineUnixSeconds`. Use `needs` to list earlier step IDs. |
| `claim` | Supply `job` and a ready `step`. Loop records the attempt and returns an operation ID. Use that ID for the authorized action. Claims coordinate agents that follow the protocol. |
| `resume` | Supply `job`. Loop rechecks the current files, skips matching work and suggests the quickest ready step that fits. Pass an optional `case` for a diagnostic check within the job deadline. |
| `report` | Supply `job`, `step` and an evidence reference in `source` for an external result. These reports are marked as reported. They cannot override a file check. |
| `reconcile` | Only after confirming that an earlier attempt stopped and had no effect, supply `job`, `step` and a `source` for that finding. The agent must claim again. Two unsuccessful attempts block further claims. |
| `save` | Supply `job` and `key` for a plan with matching checks on every step. Use `start` with a new job, `workflow` set to that key and fresh checks. Only the goal, constraints and step descriptions carry over. |

Include `project` on every request except `projects` and the latest `revision` on each change. After a revision conflict, read again before acting. A second agent can resume the example with `{"action":"resume","project":"example","job":"draft1"}`. If the file matches, the agent can skip the write. If a claimed step is unresolved, inspect the outcome first. Loop never automatically replays a change.

Each check compares the bytes of a local regular file up to 8 MiB. A matching digest identifies content. It cannot prove who wrote the file, evaluate meaning or verify an external service. The built-in `write_file` action also reads back the written bytes immediately. For an append, this checks only the appended bytes and final length.

Keep secrets and customer records out of shared work. Records are private files under `work-v1` in the Loop data directory. They are stored in plain text. Each project allows up to 32 notes, jobs and workflows per category, 512 KiB total.

### When an agent gets stuck

For a nonempty search, `selection` flags tied apps, incomplete discovery or a query to refine. An exact app name skips extra action lookups on unrelated apps. Use a computer-qualified ID when two computers have apps with the same name. The local agent interface gives search up to 8 seconds and inspection up to 15 seconds. Actions keep their own execution limits.

Within a `loop mcp` session, a second failed attempt or unchanged lookup returns `progress` with elapsed work time and a suggested next step. A third suggests stopping that line of work. A failure taking at least 15 seconds gets immediate feedback. Uncertain changes always require checking the target before retrying. Three identical successful action responses prompt verification. Feedback is advisory and never replays, cancels or authorizes an action.

Loop keeps fingerprints and timing for up to 32 requests in memory, dropping a request after two minutes of inactivity. A different operation ID alone doesn't count as progress. The timer counts time spent inside Loop calls. It cannot limit how long an external AI spends thinking.

## Choose the next check

Suppose a chart is blank. The source could be empty, the export stale, the filter wrong, or the chart broken. Loop can work out which check to make first and how much it could cost to narrow the list. Try the built-in example on this computer.

```sh
loop reason --example | loop reason
loop reason --example | loop --json reason
loop schema reason
```

Loop recommends checking whether the export has rows. If it does, look at the filtered rows next. If it doesn't, check the source. Either path takes two checks under the example's assumptions.

For your own case, pipe one JSON object into `loop --json reason`. An agent can pass the same object as `case` to `loop__search` with `type: "next_check"` when advertised. The planner reads only that input. It runs no actions, opens no connections and saves no case history.

```json
{
  "hypotheses": ["empty source", "stale export", "wrong filter", "render error"],
  "checks": [
    {"id":"export has rows", "yes":["wrong filter","render error"], "no":["empty source","stale export"]},
    {"id":"source has rows", "yes":["stale export","wrong filter","render error"], "no":["empty source"]},
    {"id":"filtered rows exist", "yes":["render error"], "no":["empty source","stale export","wrong filter"]}
  ],
  "observations": [
    {"check":"export has rows", "result":"yes", "source":"fixture/export.csv@v2"}
  ],
  "budget": 1
}
```

- Supply 2–12 competing explanations and up to 32 checks. A name omitted from both prediction lists stays possible for either answer. Use short labels and evidence references without secrets. Input is limited to 64 KiB.
- Use the same units for each check's `cost` (default 1) and the remaining `budget` (optional). Loop looks ahead across possible yes/no answers. It minimizes the largest number of explanations that could remain, then the worst total cost. Equal plans favor the cheaper first check, then input order.
- To time-box an investigation, set `deadlineUnixSeconds` once to the end time in Unix seconds. Express cost and budget in seconds and keep that deadline across calls. Loop uses the smaller of the remaining time and the supplied budget. At `state: "deadline"` it suggests no further checks. This bounds recommendations only.
- For `state: "check"`, inspect the proposed action and permissions separately. Append the observed result with a source for the same target and revision, update the remaining budget and resubmit. Use `unknown` for an inconclusive check. It rules nothing out and Loop skips that check on the next pass. Up to 64 observations are supported.
- For `conflict`, reconcile the flagged observations. For `need_check`, supply a check that distinguishes the indicated pair. For `budget`, stop or find a cheaper check. A `candidate` is the only listed explanation consistent with the supplied evidence. Confirm it independently before acting.

The cost and coverage estimates assume accurate predictions and conclusive answers. Loop cannot tell whether the list is exhaustive or the evidence is correct.

## Automation and help for agents

```sh
loop schema                         # JSON command catalog
loop --json inventory
loop --json search git
loop --json inspect studio/git
loop --json use --dry-run studio/git -- status
loop --json use --no-input --timeout 30 --operation-id job-42 studio/git -- status
```

<details>
<summary>Try v6 on staging</summary>

The staging installer puts `loop-staging` in `~/.local/bin` and keeps its files under `~/.local/share/loop-staging/data`. Use a test account and sample apps. You do not need to add a real computer to your account.

```sh
curl -fsSL https://staging.useloop.sh/install | sh
loop-staging login
loop-staging network status
loop-staging add greeting --no-args -- /bin/echo hello
```

On the first computer, approve adding it and wait for your network to appear. On a second computer, install again and sign in to the same staging account. Once both are added, `loop-staging list` and `loop-staging use greeting` work there. The computer that owns the network must be on when you add a new computer. If your account does not support adding computers, or you say no, use the invite code steps in "Connect your computers" above.

Connect an agent in the cloud to `https://staging.useloop.sh/mcp` with that test account. Look for this computer, then call `find_actions` and `run_action`. Each computer shares only its own supported apps. Use `loop-staging agents add hosted --only greeting --replace` to limit what the cloud can use on this computer, or `loop-staging agents revoke hosted` to block it. Signing out stops the link. Use `network remove` on the owner’s computer to take a trusted computer out of your network.

</details>

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THREAT_MODEL.md](THREAT_MODEL.md).
