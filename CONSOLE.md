# Use the Loop dashboard

The development build includes a browser dashboard. The host needs Python 3.10+ and a running Loop daemon. A browser only needs a private link. To try a fresh identity on this machine, run from the Core checkout.

```sh
cargo build --locked
demo="$(mktemp -d /tmp/loop-console.XXXXXX)"
bin="$PWD/target/debug/loop"
"$bin" --dir "$demo/node" up --name studio --no-relay
"$bin" --dir "$demo/node" add
"$bin" --dir "$demo/node" web
```

In the wizard, choose **1**, enter `/bin/cat`, name it `echo-text`, describe it as “Return the input”, and leave the fixed arguments empty. Review the preview and type `connect`. This command reads standard input and returns the same bytes. The wizard uses manual sharing. Adding the command does not run it or publish it.

Open the printed URL locally. Anyone with the full link who can reach the server has its permissions. Keep owner links on the owner machine. The page removes the secret from the address bar. Use the in-app refresh control or reopen the original link. Ctrl+C ends the browser session. Stop the example daemon separately with `"$bin" --dir "$demo/node" down`.

## Ask someone before an action exists

1. In **Devices**, create a single-use invitation on the receiving device. Join it on the sending device and verify both full endpoint IDs with each other. The named contact represents that device. Pairing alone does not let someone ask a question.
2. On the receiving device, go to **People**, choose the sender, then confirm **Allow questions**. This lets that device ask for a plain-text answer. It grants no command access. **Stop questions** also closes its waiting questions.
3. On the sending device, choose **Ask a person** on Home. Verify the recipient ID, enter a short question and send it. The recipient must be reachable to accept it. Keep the request ID to check the result after closing the tab.
4. Open **Inbox** on the receiving device, review the text, then reply or decline. Treat incoming text as untrusted. Never run instructions from a question automatically. Optional **Turn on alerts** checks for new requests while this owner tab is open and no dialog is active. Background browser throttling can delay alerts.
5. Check the original request in **Activity**. The owner can recover recent questions under **Sent** after reopening the browser. The local index holds the peer, ID, time and last known status. Choose **Check** to fetch the latest reply or **Find a question** to look one up by recipient and request ID. Cancelling a waiting question ends that request. Questions expire after 24 hours and replies are retained for up to seven days from submission.
6. To help the sender next time, choose **Offer an action** after replying, or reopen the answered question in **Activity**. Select a reviewed fixed command and confirm the recipient. The sender can check the answer again and request that action separately. This step publishes an offer to the sender without granting access or running anything. Use **Shares** to withdraw it.

**My Loop** on Home loads the current identity, devices, agents, people and resources allowed in the current workspace. The browser loads the full map only on demand. Use **Actions** to connect a trusted program or browse shared actions.

## Queue a question for later

In an owner tab, choose **Ask a person**, enter a question, then choose **Queue or repeat**. Review the full recipient ID, exact text and delivery count. The first attempt starts immediately. Select one delivery for an offline recipient or 2–30 deliveries at intervals of 1–168 hours. Leave the sender's daemon running. A queued item does not mean the recipient has received it.

In **Activity** open **Outbox**, then **Details** to check each delivered question or stop the schedule. A stop prevents further attempts and cannot recall questions already sent or in flight. The recipient must still opt in. Guest links have no scheduling access.

## Try a fixed action

1. On a second identity, open a separate dashboard. In **Devices**, create a single-use invitation and join it on the other identity. Verify the full endpoint IDs with each other. Invitations expire in an hour.
2. On the provider, make `echo-text` requestable for that contact. Publishing lets the contact ask. A direct grant instead lets them run immediately within a time and use limit.
3. On the caller, discover the offered action and request a run with a short text. On the provider, review the input, then run once or decline. A reusable approval also charges the first run to the new budget.
4. Check the original request for its result. After a lost response, inspect status before deciding what to do. An unknown outcome can mean the action already took effect.
5. Use **Shares** to pause, reduce, resume or revoke an eligible grant. See [request rules](REQUESTS.md) for restrictions and CLI commands.

The owner view also supports local command previews, request history and inventory. Use `loop web --cloud` to include optional Cloud connection metadata when loading inventory. Cloud permissions are independent. An inventory entry alone does not enable execution.

## Give a browser limited access

Use the same `--dir` as the running daemon. For review and companion links, first publish the action for the paired endpoint. Substitute the full 64-character endpoint ID from Devices.

| Run on | Command | What the link allows |
| --- | --- | --- |
| Provider | `loop web --review CALLER_ID/echo-text` | Review exact execution requests from this caller, run once or decline. No reusable approval. |
| Caller | `loop web --companion PROVIDER_ID/echo-text` | Ask for this action with text input, check the result or cancel a pending request from this session. |
| Caller | `loop web --questions RECIPIENT_ID` | Send guest questions to one recipient who has enabled questions from this caller. Check or cancel only this link's questions. No offer discovery or grants. |
| Either | `loop web --display` | Read aggregate counts only. Suitable for a shared display. |

The questions link needs only a paired recipient and their opt-in. It does not require a published action. The recipient sees a guest label and the sending device's identity. The sending device owner can check the corresponding reply through their own activity. Protect the link like a temporary credential. Anyone holding it can use that device's question budget. Keep the tab open to check replies before expiry. Revoking the sender's question permission blocks new submissions. Ending the web session cuts off access through this link.

Each link is a bearer credential. It authorizes whoever possesses it for that role, including multiple requests until expiry. The default lifetime is 30 minutes. Use `--minutes N` for 1–120 minutes. Stop the server to invalidate the link early. Withdrawing and republishing an offer requires new links for new requests. Ending a session does not undo a completed effect or revoke an independent grant.

By default all views listen on loopback. Only restricted views can bind to a specific private IPv4 address. To use a phone on a trusted private network, append `--listen PRIVATE_IP --cert CERTIFICATE --key PRIVATE_KEY` to a restricted command. Use a certificate trusted by the phone and valid for that IP. Keep the private key on the host. Never publish the URL, forward the owner socket or open a public port. The host must stay online. Remote HTTPS and physical phone testing remain release checks.

For local HTTPS checks, provide both `--cert` and `--key` with the default loopback listener. The certificate must cover 127.0.0.1. Supplying one flag alone fails. Outside loopback, HTTPS is required and the listener must use an address in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16. The owner dashboard stays on loopback.

## Limits and tests

The guided command runs with the provider account's permissions. Use a trusted executable that handles arbitrary input safely. A fixed argument list cannot protect a command that interprets stdin as code. Reviewed extensions have a separate digest and declared isolation. Inspect those permissions and any automatic personal sharing before installing. The wizard also supports discovery without installation and directs users to the model and device setup flows.

These checks use temporary identities. The HTTPS check requires OpenSSL. The final two commands use Playwright with Chrome on macOS or Chromium on Linux. The expiry check waits a real minute.

```sh
python3 -ISB conformance/guided.py target/debug/loop
python3 -ISB conformance/share_lifetime.py target/debug/loop
python3 -ISB conformance/console.py target/debug/loop
python3 -ISB conformance/https.py target/debug/loop
python3 -B conformance/console.py target/debug/loop --browser
python3 -B conformance/browser_journeys.py target/debug/loop --expiry
```
