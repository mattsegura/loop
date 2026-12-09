# One Loop identity for each bot and each sender

Loop gives each Agent its own identity: its own rate limit, its own Profile and Connection/Skill permissions, and its own name in the Activity log.
Two kinds of app put many bots or people behind one connection. If you connect such an app one time, all of them
are one Agent in Loop. This document shows how to give each of them its own identity.

| App | Who is behind it | One identity for each |
| --- | --- | --- |
| Orca | Many bots and agents on one computer or server | Bot: a server that only the bot gets, with its own key |
| OpenClaw | Many senders (people who send messages to the Gateway) | Sender: `oauth.identity: "per-requester"` |

The code is in `lib/agents/host-identities.mjs`. The script `scripts/host-identities.mjs` prints the commands and
the steps for your setup. It changes nothing, and no output holds a key.

## Orca

Orca has a list of MCP servers under **Settings → MCP servers**. Orca signs in to such a server one time, and each
agent on that host uses that sign-in. Do not add Loop there if your bots must be different Agents in Loop.

An Orca bot can have an MCP server that only it gets. Orca keeps the key of that server encrypted and adds it to
each call, so the bot does not hold the key. Use this for Loop.

### One key for each bot

1. In Loop, open **Agents → Add agent → More apps → Orca**.
2. Select **Share selected access with a key**. Give the agent the name of the bot, and select what it can use.
3. In Orca, ask the bot to add an MCP server that only it gets. Give the name `Loop` and the address of Loop.
4. Give the key in the field that Orca shows for the `Authorization` header. Do not paste a key in the chat.

Do this one time for each bot. One key is for one bot.

A Loop on the same computer as Orca works: the address is then `http://127.0.0.1:8799/mcp`.

Print the per-bot setup steps without touching any config:

```sh
node scripts/host-identities.mjs orca --url https://useloop.sh/mcp --bot "Sales Bot 1" --bot "Sales Bot 2"
```

## OpenClaw

OpenClaw keeps its MCP servers in its own config. Change it only with its command line.

### The shared sign-in (the default)

```sh
openclaw mcp set loop '{"url":"https://useloop.sh/mcp","transport":"streamable-http","auth":"oauth"}'
openclaw mcp login loop
```

`openclaw mcp login` makes one sign-in that the operator manages. All senders use it, so all senders are one Agent
in Loop. This is correct only when one person uses the Gateway.

### One identity for each sender

Set `oauth.identity` to `"per-requester"`. Each sender then signs in to Loop with their own link.

```json5
{
  gateway: {
    publicOrigin: "https://gateway.example.com",
  },
  mcp: {
    servers: {
      loop: {
        url: "https://useloop.sh/mcp",
        transport: "streamable-http",
        auth: "oauth",
        oauth: { identity: "per-requester" },
      },
    },
  },
}
```

Rules of OpenClaw for per-requester sign-in:

- **`gateway.publicOrigin` is necessary, and it must use HTTPS.** After a sender approves, Loop sends the browser
  to `<gateway.publicOrigin>/oauth/mcp/callback`. The browser of each sender must be able to open that address.
  Plain `http://` is right only for `localhost`, `127.0.0.1` or `[::1]`, for work on one computer. Without the
  value, the sign-in result and `openclaw doctor` report the problem.
- The server must have an HTTP address, and it cannot use `oauth.authProfileId`.
- `openclaw mcp login` and `openclaw mcp logout` manage only the shared sign-in. They do nothing for a sender.
- A sender gets the sign-in link the first time that it uses a tool of Loop. The sender then tries again.
- A sign-in link works one time, for the person who opens it. Use per-requester sign-in only where you trust each
  person in the chat, or in a private chat.
- Scheduled work and subagents of OpenClaw do not get the account of a person.

Print and check your setup:

```sh
node scripts/host-identities.mjs openclaw --url https://useloop.sh/mcp \
  --identity per-requester --public-origin https://gateway.example.com --senders senders.json
```

The script ends with exit code 1 if `--public-origin` is absent or not correct.

### A key in place of a sign-in

```sh
openclaw mcp set loop '{"url":"https://useloop.sh/mcp","transport":"streamable-http","headers":{"Authorization":"Bearer ${LOOP_TOKEN}"}}'
```

Set `LOOP_TOKEN` in the environment of the Gateway. The config then holds only the reference, and
`openclaw mcp doctor` reports no literal key. All senders use that one key, so they are one Agent in Loop.

## Default Permissions for External Senders

Text from a person who sends messages to a gateway is untrusted input. When an OAuth client named OpenClaw signs in for the first time without an explicit permission selection, Loop creates its Agent with restricted defaults (`newOAuthAgentDefaults('openclaw')`):

- `canManage: false` (cannot manage Connections, Vault, or other Agents)
- `memoryAccess: 'read'` (read-only Memory)
- `noPersonalCredentials: true` (cannot use Personal Vault credentials)

The Owner can adjust the Agent's Profile, Connections, Skills, and Memory access anytime under **Agents**. A later sign-in of the same client does not overwrite those settings.

### The sender map

A sender map says which Loop identity and scope each sender gets. It is a JSON file that you keep:

```json
{
  "default": { "memoryAccess": "read" },
  "senders": {
    "+15550100": { "name": "Ana", "memoryAccess": "read", "profile": "support" },
    "U04ABCDEF": { "name": "Ben", "memoryAccess": "none" }
  }
}
```

| Field | Values | Meaning |
| --- | --- | --- |
| `name` | text | The name of the Agent in Loop: `OpenClaw: <name>`. |
| `memoryAccess` | `"read"` (default), `"none"` | Whether this sender's Agent can read Memory notes. |
| `profile` | text (optional) | Optional Loop Profile tag for this sender's Agent. |

A sender with no row gets `default`. With no `default`, a sender defaults to `memoryAccess: "read"`. The match of a sender id is exact; letter case and outer spaces do not count. Loop refuses a map with a name that looks like a key or with an unknown field.

In code:

```js
import { resolveSenderIdentity } from './lib/agents/host-identities.mjs';

resolveSenderIdentity(map, '+15550100');
// { sender: '+15550100', known: true, memoryAccess: 'read', profile: 'support', agentName: 'OpenClaw: Ana' }
```

### Apply a row

Loop sees the OAuth client of the Gateway. It does not see the sender id of OpenClaw. Thus Loop cannot select the
row by itself, and the Owner applies a row one time, when the sender signs in. The script prints these steps for
each sender:

1. Open the sign-in link of the sender and approve it in Loop as the Owner.
2. In Loop, open **Agents**, select the new OpenClaw agent, and give it the name of the row (`OpenClaw: <name>`).
3. Keep management off, set Memory to the row's `memoryAccess`, and grant only the Connections, Profile, and Skills that this sender can use.

## Limits

- Loop makes one Agent for each OAuth client id. If a gateway uses one client id for all its senders in one Loop
  workspace, those senders are one Agent there.
- Restricted external-sender defaults apply automatically to an OpenClaw OAuth sign-in. An Agent created with a key
  uses the permissions you select when creating it.
- Loop finds OpenClaw and Orca by the name of the OAuth client. A client with another name is treated as a standard
  OAuth agent.
