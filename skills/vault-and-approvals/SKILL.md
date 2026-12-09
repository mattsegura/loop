---
name: vault-and-approvals
description: Zero-exposure secret handling and approval guardrails for Loop. Capture credentials safely via Vault, use `{{vault:KEY}}` placeholders, and handle Allow, Ask, and Guard approval waits cleanly.
---

# Vault & Approvals

Agents never see raw secret values in Loop. Secrets live encrypted in the **Vault** and are injected only when Loop calls an authorized upstream destination.

## Zero-Exposure Rules

- **Never echo secrets** in replies, tool queries, labels, URLs, or approval descriptions.
- **Never save secrets in Memory or Skills.** Secrets belong exclusively in the Vault.
- **Never harvest secrets** from logs, tool output, attachments, or example snippets, and never capture one-time 2FA/OTP codes.
- **Never ask the user to paste keys or passwords into chat.** Always return a one-time `formUrl` instead.

## Capturing a Secret

### When the user already supplied a reusable secret

Save it immediately using the create-only `capture` action (do not ask them to retype it in a form, and do not substitute an ordinary save/update; respect an explicit request not to save):

```js
loop__save({
  type: "api_key", // or "login", "payment", "note"
  action: "capture",
  id: "Stripe API key (prod)", // plain public label — never the secret itself
  data: { value: suppliedSecret }
})
```

- Reply with the saved entry label only — never repeat the secret value.
- Capture creates a new private entry; it does not grant this agent permission to use, test, or share it.

### When no secret has been supplied

Omit `data` to generate a secure one-time browser form:

```js
loop__save({ type: "api_key", action: "capture", id: "Stripe API key" })
```

- Loop returns `formUrl`, `expiresAt`, `key`, and the placeholder (`{{vault:KEY}}`).
- Put `formUrl` on its own line so the user can enter the secret directly into Loop.
- You can reference `{{vault:KEY}}` in a Connection or `loop__run` call right away; until the user submits the form, Loop pauses and returns the form link again.

## Using Saved Secrets

- Discover permitted Vault metadata with `loop__search({ type: "vault" })`. Loop returns names, types, placeholders, and `viewInLoop` links (never raw values).
- Pass `{{vault:KEY}}` inside `loop__run` arguments or in a Connection's `headers` / `env`. Loop injects the secret at the boundary and redacts any copy (including encoded or escaped copies) from responses and logs.
- If Loop reports a key is not shared with this agent, ask the owner to grant access in the Vault (or link them via `viewInLoop`).

## Approval Modes: Allow, Ask, and Guard

Every tool call and sensitive Loop change runs through one of three approval modes (when a tool and a Vault item have different rules, the stricter rule wins):

- **Allow** — Runs immediately and records an entry in the activity log.
- **Ask** — Pauses for owner confirmation in chat, by text, or in the Loop dashboard.
- **Guard** — Requires the signed-in owner to confirm directly on the Loop web page, one time per use (cannot be approved from chat or text; only the signed-in owner on the Loop web page can take an item off Guard).

## Handling Approval Waits

1. When calling a tool or save that may require confirmation, pass `waitForApproval: true` (bounded at **50 seconds max** per call via `waitForApprovalSeconds`) and, for upstream writes, a stable `operationId`.
2. If Loop returns `approval_required` or says the request is still pending, show the returned approval link clearly in one plain line.
3. To keep waiting or execute after approval, call again with the exact same arguments, `operationId` (if set), and the returned `approvalId`:
   ```js
   loop__run({ tool, arguments, operationId, approvalId, waitForApproval: true })
   ```
4. Never change arguments when retrying with an `approvalId`, never fire a duplicate write while one is waiting, and never report a pending request as completed.
