# Three checks for one Core binary

A resource is the thing a provider owns. A capability is one action it offers. In these checks the signed directory maps each resource name to one serving identity. Each provider enforces its own limits through a fixed command. The caller only knows the action and the inputs it accepts.

| Core responsibility | What the check observes |
| --- | --- |
| Identity | Temporary `studio` and `alex` identities pair over iroh with relays disabled. |
| Capability | Only the selected action appears. Its executable, arguments and input validation stay with the provider. |
| Grant | Bind identifies the provider. Dial limits the caller, action, number of attempts and expiry. |
| Receipt | A bound call spends its use and reserves a provider receipt together. An interruption leaves the effect uncertain. |
| MCP | Claude Code, Codex and Pi each use the same Core server command. The server offers search, inspect and run. |

## Try the protocol without external services

From the checkout on macOS or Linux with Python 3.10+, run the following.

```sh
cargo build --locked
python3 -ISB examples/proofs/check.py --loop target/debug/loop --demo
```

The demo installs a synthetic `model.generate` extension backed by `/bin/cat` in a disposable network. It echoes each prompt so the caller can check every result. The provider grants Alex 100 attempts for ten minutes. The caller discovers the action, uses it by name, checks the provider receipt and tries a duplicate ID. The demo verifies that the duplicate costs no extra use, the 101st call fails, and revocation blocks a fresh grant. Both identities are discarded on exit.

## Development run on December 12, 2026

The same local macOS ARM64 debug executable reported version 4.1.0 and SHA-256 `e21ac8e9e35f987112e9003a406ec1da11837fd5a4b775a82938d928dcc43eff`. This identifies an uncommitted development build. A rebuild can produce a different digest.

| Check | Observed result |
| --- | --- |
| Model | SmolLM2-135M-Instruct Q4_K_M produced ten completions. The eleventh was denied. A fresh grant was revoked during execution and its next call was denied. |
| Doop | Claude Code, Codex and Pi each returned the live guide and a successful provider receipt. The fourth attempt was denied. |
| Hetzner GPU | **Blocked.** The registered VM exposed a Virtio display adapter with no visible NVIDIA or ROCm compute device. No GPU workload ran. |
| Separate CPU check | A synthetic job ran over SSH on the registered host. The Mac observed the remote process gone 1.97 seconds after the stop request. The recorded exit was 130 and the outcome remained `unknown`. |

The weights came from [the pinned SmolLM2 GGUF revision](https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/tree/09816acd5d99df7be770d85ea30822623dab342c). The downloaded file matched the repository's SHA-256 `2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d`. The runner requires a local file and never downloads weights.

## Run from a macOS checkout

Use Python 3.10 or later. Each check uses disposable local profiles and prints the executable SHA-256. Review the external programs and select only resources you control. An existing Loop installation, contacts and grants are left alone.

```sh
cargo build --locked
python3 -ISB examples/proofs/check.py --loop target/debug/loop \
  --model /absolute/path/to/trusted.gguf --doop-source pi:loop --gpu-host hetzner-dev
```

Flags can also run separately. The GPU check stops if the host has no visible NVIDIA device. Choose `--cpu-host hetzner-dev` explicitly to exercise the remote control path on a CPU. The two flags are mutually exclusive.

### Local model

The [macOS model adapter](../../extensions/model/README.md) needs Homebrew llama.cpp and the listed sandbox dependencies. The runner verifies the synthetic Alex identity and previews and applies “Let Alex use my AI model 10 times for 10 minutes.” It checks ten nonempty model results and ten provider receipts. Attempt eleven must be denied before the model ledger changes. It then issues a separate two-use grant, interrupts an active request by revoking Alex and checks that a later request cannot enter the model. This checks access and execution, independent of answer quality.

### Doop Design

The provider needs an existing authorized Doop connection through Pi's `loop` or `loop-cloud` MCP entry. The runner reviews only `get_guide` and packages [a fixed read-only action](guide.py) for the `doop-instructions` topic. It grants three calls. The authenticated upstream stays on the provider. A pipe is never granted to the caller.

The three actual client CLIs run in temporary homes. Each receives generic Core MCP settings and a local scripted model that selects the same discovery and invocation steps. The test checks the live guide heading returned to each CLI and a separate successful provider receipt per call. It checks that a fourth call is denied. It does not exercise project writes, autonomous model reasoning or installation in an existing client profile. Cloud is an upstream dependency for this particular integration.

### Remote compute

[The compute provider](compute.py) uses the Mac's registered SSH alias `hetzner-dev`, an existing verified host key and noninteractive authentication. Both Loop peers are temporary Mac processes. The fixed SSH command starts only a short, low-priority synthetic job on Linux. No remote service is installed. The remote worker publishes its PID in a temporary private directory after the first calculation, which is removed during cleanup. The workload has a 25-second outer deadline.

GPU mode requires a visible NVIDIA device and CUDA-enabled PyTorch available to the host’s `/usr/bin/python3 -IB`. The worker verifies a matrix operation on CUDA and synchronizes before publishing its PID. CPU mode uses the Python standard library. Both check `loop receipt proofcpu --provider` or `proofgpu` while the call is running, then use `loop cancel <id>`. The runner checks that the remote process exited early, that the provider recorded exit 130 and that a second job cannot start on the spent grant.

`cancelRequested` acknowledges a signal. An `unknown` result means the external effect remains uncertain. Check the provider before retrying. A native Linux Loop provider and direct cross-host iroh path require a separate deployment and test.
