# Keep a private Loop online

Use these service templates on a computer that stays awake, such as a private Linux host or a signed-in Mac. They run the native daemon in the foreground and restart it after failure. No browser, HTTP listener, account link or grant is created. The daemon uses its normal peer networking, including relays when available.

The service account owns the files, the control socket and every command run by the provider. Choose a dedicated non-administrator account. The templates use a separate identity in `$HOME/.loop/provider`. Start with an empty directory, keep the identity on one host and use the same development build on both ends. Set the executable path to the reviewed binary for the host. An older installed binary might lack the request commands.

## Linux user service

Review [loop-provider.service](loop-provider.service) and put it in the service account's user unit directory, typically `~/.config/systemd/user/`. With the binary at `~/.local/bin/loop`, run the following from that account.

```sh
systemctl --user daemon-reload
systemctl --user enable --now loop-provider.service
systemctl --user status loop-provider.service
```

A user service depends on the user manager. Check its lifetime after logout on the chosen host. Disable and stop it with `systemctl --user disable --now loop-provider.service`.

## macOS LaunchAgent

Copy [local.loop.provider.plist](local.loop.provider.plist) to the provider account's `~/Library/LaunchAgents/` directory. Replace both `/ABSOLUTE_HOME` placeholders with the absolute home path. Check the executable path and XML before loading it. A LaunchAgent runs within the signed-in user's session.

```sh
file="$HOME/Library/LaunchAgents/local.loop.provider.plist"
plutil -lint "$file"
launchctl bootstrap "gui/$(id -u)" "$file"
```

Unload with `launchctl bootout "gui/$(id -u)" "$file"`. Move the plist out of LaunchAgents to prevent it loading at the next login.

## Offer one action

Run these locally as the provider account with the reviewed binary. Verify the provider endpoint, then pair a caller using a private single-use invite and compare both full public IDs before setting `CALLER_ID`.

```sh
export LOOP_DIR="$HOME/.loop/provider"
loop --json status
loop expose cmd build-status --manual --no-args -- /bin/echo 'Synthetic build 42 passed'
loop requests publish "$CALLER_ID" build-status
loop requests receive "$CALLER_ID" on
loop requests inbox
```

The caller can now ask questions and request a build check. Answer a question or review a run from the provider's [owner console](../../CONSOLE.md). A [restricted review link](../../CONSOLE.md#give-a-browser-limited-access) can authorize a single caller's action on a private network. Keep the owner socket private. Review [request and withdrawal rules](../../REQUESTS.md) before granting recurring access.

The host must have access to the actual resource. A separate online host cannot run a command on a sleeping laptop. The [sender outbox](../../OUTBOX.md) can defer a question until both devices are available. These templates do not provide a hosted inbox or mobile push service.
