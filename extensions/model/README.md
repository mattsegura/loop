# Offline completion

This experimental extension runs a single GGUF model on macOS with Python 3.10+, Homebrew llama.cpp, ggml, OpenSSL, libomp and the matching development build of Loop. It never downloads a model. Core applies one restrictive macOS profile to the adapter and inference process before either receives input.

For guided setup, run `python3 -I -B extensions/model/setup.py --loop target/debug/loop` from the checkout. It looks for GGUF files under `~/Models`, `~/.lmstudio/models` and `~/.cache/huggingface/hub`. Use `--scan DIR` or `--model FILE` to select another location. With one candidate, `--apply` initializes and starts a fresh private provider. [Pair and share with a contact](../../SHARING.md).

## Set up a dedicated provider

Use a fresh directory and a GGUF file you trust. Preview before applying. Setup builds a package containing the chosen model path, runtime paths, fingerprint and worker policy. Review these paths. The generated package digest also includes the resolved Python executable. The adapter rechecks model and completion executable contents before generation. Shared library contents are not hashed.

```sh
provider="$HOME/.loop-offline"
python3 -I -B extensions/model/setup.py --loop target/debug/loop --dir "$provider" --model /absolute/path/to/model.gguf
python3 -I -B extensions/model/setup.py --loop target/debug/loop --dir "$provider" --model /absolute/path/to/model.gguf --apply
printf 'Reply with one word.' | target/debug/loop --dir "$provider" run local/complete
```

Use setup for installation. The source manifest is a template and cannot generate text on its own. The older standalone `model.sb` file is not applied. Nested macOS sandbox initialization fails, so Core builds the profile from the generated authority declaration in [the launcher](../../src/task_runner.rs).

Pair with one trusted caller using `loop --dir "$provider" invite`. Keep the ticket private. On the caller, use `loop join` with that ticket. The provider name comes from its own `up --name inference` command. Use the caller's actual name from the provider's peer list.

```sh
loop --dir "$provider" peers
loop --dir "$provider" allow reviewer --only complete --max-uses 5 --ttl-secs 3600
loop --dir "$provider" access
```

On the caller, provide the prompt on stdin.

```sh
printf '%s' 'Give a one-sentence summary of photosynthesis.' | loop run inference/complete
```

MCP clients can use `loop_run` with `{"target":"inference/complete","stdin":"Reply with one word."}`. For a tracked CLI call use `loop run --operation-id prompt-01 --stdin inference/complete`. In the [signed network setup](../../SHARING.md#bind-a-resource-and-grant-a-single-action), use `model.complete` as the target. Queued commands have no stdin. If you request human approval, the preview identifies the command and allows one stdin stream. **The owner cannot preview the prompt on that streaming path.** For exact review use [requests](../../REQUESTS.md) with the explicit `--stdin` flag instead. Publish `complete` for a standalone provider or `model.complete` for a bound one.

## Limits and trust

- Use a dedicated provider with no other targets or hooks. Give each peer a direct, nondelegatable grant of at most 100 uses lasting at most 24 hours. The trusted launcher supplies aggregate grant limits to this adapter. It rejects an incompatible provider configuration. A bad grant can block all generations.
- The daemon locks the native worker and saves an attempt in its private `worker-budget.json` before launch. One worker may run at a time. The shared budget is 100 attempts per UTC day, including local runs. An invalid request or failed worker can consume an attempt. A busy worker can still cost a grant use. Reinstalling the extension does not reset the ledger.
- Each prompt accepts 1–4096 nonblank UTF-8 bytes. The worker uses two CPU threads, up to 256 generated tokens, 16 KiB output and a 60-second command deadline. Core restricts both processes to the installed snapshot, model, declared runtime and required system resources. The sandbox permits child process creation for inference and file metadata reads. It denies network traffic and access to the daemon socket, keys, grant state and quota file. This profile does not enforce a memory or CPU usage quota. Trust the host administrator, model and installed runtime.
- Never reuse a legacy model directory. This Core refuses to rewrite it. Set up a fresh provider after runtime, model or sandbox changes, pair again, and retire the old provider. To remove the current extension, run `loop --dir "$provider" extension remove model` and `loop --dir "$provider" down`. Removing a package preserves the model file and private directory.

Run the portable unit tests with `python3 -I -S -B extensions/model/test_adapter.py`. On a configured Mac, run `python3 -I -B extensions/model/smoke.py` from the checkout after `cargo build --locked`. It generates tiny test weights, installs this extension on a temporary provider, and checks that a paired caller receives a generated `Z` and loses access after one use. The test exercises the real sandbox and llama.cpp without downloading a model. For useful completions supply your own compatible GGUF file.

### Optional signed network

With a fresh directory, `setup.py --bind-ttl-secs 3600` previews an owner network with one `model.complete` action. Add `--apply` to initialize this profile. It requires a matching Core build, state version 4, the owner's active Bind and no network-wide shares. Fresh standalone directories use `complete` and version 3. The installed package records the selected mode. Both modes use the same worker sandbox, limits and grant checks. See the [ten-call walkthrough](../../SHARING.md#bind-a-resource-and-grant-a-single-action).
