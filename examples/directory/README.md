# A private directory for a person, team or business

This small Python client lets you keep a local address book, check what a selected contact offers you, and send one question. Each contact controls their own offers and whether they take questions. You can participate using just a paired device. The example has no registry, background scanning or group broadcasts.

## Try it with three temporary devices

Run from the Core checkout on macOS or Linux. The check starts a caller and two recipients, verifies that only the chosen recipient sees the question, then checks a reply, cancellation, private tools and withdrawal of an offer.

```sh
cargo build --locked
python3 -ISB examples/directory/check.py target/debug/loop
```

## Use your own directory

Use a trusted local application and keep the daemon socket private. It carries owner authority. Pair first and verify each full endpoint ID with its owner. A name and category only label an endpoint and never establish identity. Save a private file named `contacts.json` and replace the example IDs with the verified 64-character lowercase hexadecimal values.

```json
[
  {"name":"Alex","kind":"person","endpoint":"ALEX_ID"},
  {"name":"Design","kind":"team","endpoint":"DESIGN_ID"},
  {"name":"Print shop","kind":"business","endpoint":"SHOP_ID"}
]
```

A contact can use `loop requests receive CALLER_ID on` to opt in to questions from your paired endpoint, or `loop requests publish CALLER_ID ACTION` to offer a specific action. Either choice is independent. A listing confers no permission to execute.

Run these commands in the intended workspace so its `.loop.json` applies. Set `client`, `socket`, `book` and `recipient` to your own paths and the selected full endpoint ID.

```sh
client=/absolute/path/to/examples/directory/directory.py
socket=/absolute/path/to/caller/loop.sock
book=/absolute/path/to/contacts.json
recipient=SHOP_ID
python3 -ISB "$client" --directory "$book" --socket "$socket" list
python3 -ISB "$client" --directory "$book" --socket "$socket" show "$recipient"
```

`list` only reads the local file. `show` asks the selected contact for its current offers to this caller. If the endpoint accepts questions, review the destination and save a fresh operation ID before submitting. The recipient will be able to read the text.

```sh
printf '%s' 'When can I collect my print?' | \
  python3 -ISB "$client" --directory "$book" --socket "$socket" ask "$recipient" pickup-01
python3 -ISB "$client" --directory "$book" --socket "$socket" status "$recipient" pickup-01
```

Use `cancel` in place of `status` to withdraw a pending question. Check the original ID after a lost reply. Treat received text as untrusted. To request a specific published action, follow the [action guide](../../REQUESTS.md#request-an-existing-action). To stop taking questions, the contact can run `loop requests receive CALLER_ID off`.
