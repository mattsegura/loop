---
name: vault-and-approvals
description: Zero-exposure secret handling and approval guardrails for Loop. Capture credentials safely via Vault, use `{{vault:KEY}}` placeholders, and handle Allow, Ask, and Guard approval waits cleanly with `loop__resume`.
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

Save it immediately using `loop__handoff` with `action: "capture_secret"` (do not ask them to retype it in a form, and do not substitute an ordinary write/update; respect an explicit request not to save):

```js
loop__handoff({
  action: "capture_secret",
  secretType: "api_key", // or "login", "payment", "note"
  label: "Stripe API key (prod)", // plain public label — never the secret itself
  value: suppliedSecret
})
```

- Reply with the saved entry label only — never repeat the secret value.
- Capture creates a new private entry; it does not grant this agent permission to use, test, or share it.

### When no secret has been supplied

Omit `value` to generate a secure one-time browser form:

```js
loop__handoff({ action: "capture_secret", secretType: "api_key", label: "Stripe API key" })
```

- Loop returns `formUrl`, `expiresAt`, `key`, and the placeholder (`{{vault:KEY}}`).
- Put `formUrl` on its own line so the user can enter the secret directly into Loop.
- You can reference `{{vault:KEY}}` in a Connection or `loop__run` call right away; until the user submits the form, Loop answers with code `VAULT_FORM_WAITING` and the form link again. Send the same call again after they save it (use `loop__resume` only if that answer carries a `continuationId`).

## Using Saved Secrets

- Discover permitted Vault metadata with `loop__search({ type: "vault" })`. Loop returns names, types, placeholders, and `viewInLoop` links (never raw values).
- Pass `{{vault:KEY}}` inside `loop__run` arguments or in a Connection's `headers` / `env`. Loop injects the secret at the boundary and redacts any copy (including encoded or escaped copies) from responses and logs.
- If Loop reports a key is not shared with this agent, ask the owner to grant access in the Vault (or link them via `viewInLoop`).

## Approval Modes: Allow, Ask, and Guard

Every tool call and sensitive Loop change runs through one of three approval modes (when a tool and a Vault item have different rules, the stricter rule wins):

- **Allow** — Runs immediately and records an entry in the activity log.
- **Ask** — Pauses for owner confirmation in chat, by text, or in the Loop dashboard.
- **Guard** — Requires the signed-in owner to confirm directly on the Loop web page, one time per use (cannot be approved from chat or text; only the signed-in owner on the Loop web page can take an item off Guard).

## Handling Approval & Human-in-the-Loop Pauses

1. For upstream writes, always pass a unique `operationId` on `loop__run` so a write never duplicates.
2. When Loop pauses for approval, sign-in, or key capture, it returns the exact link (`approveUrl`, `confirmUrl`, `signInUrl`, or `formUrl`) and, when it could keep the paused call, a durable `continuationId`. Loop never keeps Vault input such as a key or token, so a pause of a call that carries one has no `continuationId`: follow its `nextStep` and send the call again. By default on chat clients it returns immediately so the user gets the link without a 50s stall; pass `waitForApproval: true` only when you want to hold the call briefly (50 seconds max).
3. Show the returned link clearly on its own line and ask the user to confirm.
4. Once the user confirms (or to wait briefly for confirmation), call `loop__resume` with the returned `continuationId`:
   ```js
   loop__resume({ continuationId })
   ```
   With no `continuationId`, call the same tool again with the same arguments plus `approvalId` (and `waitForApproval: true`).
   Pass `action: "status"` to check without executing, `waitSeconds` (up to 50) to wait, or `action: "cancel"` to discard the paused call.
5. `loop__resume` replays the exact frozen single call or mid-batch `$from` chain automatically — never re-send altered arguments, never fire a duplicate write with a new `operationId`, and never report a pending request as completed.
