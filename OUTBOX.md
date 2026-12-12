# Offline Request Delivery (Outbox)

The local daemon can hold a single pending request when a paired peer is offline and deliver it once when the peer becomes reachable.

- Supports **any universal request**: open requests or targeted capability requests (with text, JSON object, or access-only payloads).
- **One-shot delivery only:** Does not schedule recurring reminders or unattended repeat execution.
- **Encrypted at rest:** Payloads are sealed with AES-256-GCM derived from the sending device's private key and wiped once closed.
- **24-hour window:** Retries every 30 seconds while the workspace policy, pairing, and offer remain valid. Closes as `delivered`, `stopped`, `blocked`, or `expired`.

```sh
# Queue an open request for offline delivery
printf '%s' 'Need today’s build summary' | loop outbox queue "$ENDPOINT" build-01 --stdin

# Queue a capability request for offline delivery
printf '%s' '{"env":"prod"}' | loop outbox queue "$ENDPOINT/build" "$OFFER" build-02 --json-stdin

# Inspect or cancel
loop outbox list
loop outbox stop build-01
```
