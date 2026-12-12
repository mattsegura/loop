# Queue a question

The development daemon on your sending device can hold a question until a paired recipient comes online. It can also send a limited series of reminders. Each occurrence is a separate plain text question. It cannot run commands, transfer access or accept alternative recipients.

Use the recipient's full verified endpoint from `loop --json peers`. In the examples below, `STUDIO_ID` is that endpoint. Choose a different schedule ID for each new intent. The recipient must have enabled questions from your sending endpoint. An owner can also use **Queue or repeat** in the browser.

```sh
printf '%s' 'Did the build pass?' | loop outbox queue "$STUDIO_ID" build-01 --stdin
printf '%s' 'What shipped this week?' | loop outbox queue "$STUDIO_ID" weekly-01 --every 604800 4 --stdin
loop outbox list
loop outbox stop weekly-01
```

The first question is due immediately. A recurring schedule has 2–30 occurrences including the first, spaced by 3,600–604,800 seconds. After the recipient accepts a question the next interval starts. Missed intervals do not produce a burst of questions. An unreadable workspace policy or a policy denying the recipient stops the schedule. Correct the policy and create a new schedule only if delivery is still intended. The local daemon must run to deliver anything. Both ends need to be reachable at delivery. Nothing is uploaded to a hosted mailbox.

| State | Meaning |
| --- | --- |
| queued | Waiting for the next occurrence or retry. A lost reply can leave delivery uncertain. |
| sending | The sender has committed this attempt. Stopping now might still allow this occurrence through. |
| delivered | The recipient accepted the scheduled questions. An answer may still be pending. |
| stopped | No more attempts. To cancel an accepted question use its individual operation ID. |
| blocked | Pairing, workspace, opt-in or local verification no longer permits delivery. |
| expired | The current occurrence missed its 24-hour delivery window. Remaining occurrences stop. |

Use an ID from the `delivered` array to read a reply. If an attempt was interrupted, check `operationId` before creating a new question. Retries use that same ID. An unconfirmed attempt may already have reached the recipient. The provider keeps question receipts for seven days.

```sh
loop requests person-status "$STUDIO_ID" OPERATION_ID
loop requests cancel-person "$STUDIO_ID" OPERATION_ID
```

The daemon retains at most 64 schedules, including closed entries, and removes each seven days after its final due time. Active question bodies are encrypted using a key derived from the sending device's private key. The schedule, IDs, destination and workspace path remain visible in private local state. A local user with the device key can recover the text. The recipient stores accepted questions and replies under the [request retention rules](REQUESTS.md). Protect both data directories and backups.

Run `python3 -ISB conformance/outbox.py target/debug/loop` after a development build for a synthetic restart, opt-out and delivery exercise.
