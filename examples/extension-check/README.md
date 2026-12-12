# Share one reading from a weather station

This local example gives a reader access to temperature while keeping battery diagnostics private. All readings are synthetic. The two commands use a fixed argument each. Neither accepts caller arguments.

## Run the check

With the release archive extracted, use Python 3.10+ and the matching installed Loop binary. From the extracted `loop-check` directory run both checks.

```sh
export PATH="$HOME/.local/bin:$PATH"
python3 -I check.py
python3 -I smoke.py --loop "$(command -v loop)" custom
```

The second check uses a separate disposable network and a peer-pinned MCP client. Expect `custom PASS sample/ready`. Neither check uses an AI account. Review the scripts before running them.

## Weather check alone

Use Python 3.9+ and a Loop build with `loop extension` support. Put `loop` and `python3` on PATH. From this directory, run

```sh
python3 -I check.py
```

From the root of a Core checkout with a debug build, run

```sh
python3 -I examples/extension-check/check.py --loop target/debug/loop
```

The check starts two temporary daemons on this machine with relays disabled. Each has its own identity and data directory. The check stops them and deletes the temporary home on exit. No cloud account, Rust toolchain or Python packages are needed once you have a compatible binary.

1. The provider installs the reviewed snapshot and confirms diagnostics work locally. The paired reader starts without permission to invoke either command.
2. The provider grants only `temperature`. The reader discovers only `station/temperature`, receives `21 C`, and gets an explicit denial on `station/diagnostics`. The check repeats after restarting the reader.
3. Updating the package withdraws the grant. A new grant returns `25 C`. Removing and reinstalling the package also requires another grant.
4. The provider revokes the reader. A successful check ends with `PASS revoked peer cannot invoke`.

## Adapt the example

Review [loop.json](loop.json), [station.py](station.py) and [station.json](station.json). The provider installs only the manifest and the referenced adapter and data. The snapshot holds fixed values. To return live readings, replace the adapter's input with a narrowly scoped data source and keep the two outputs separate. Provider code runs with the account's OS permissions.

For an already paired test network, use `loop extension inspect .` and `loop extension install .` on the provider, then `loop allow reader --only temperature --keep`. Substitute the actual reader name. On the reader, run `loop map --peer station` and `loop run station/temperature` with the actual provider name. For a peer-pinned agent, start `loop mcp --peer station` and ask it to find `temperature` via `loop_search` and invoke `station/temperature` via `loop_run`. The automated check covers the CLI on one host.

Remove the example with `loop extension remove weather` on the provider. This withdraws access to both example commands.
