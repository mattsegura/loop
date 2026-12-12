# Share one capability with a contact

Install a matching development build on each endpoint. In these examples `loop` means the new binary. From the checkout, use `cargo build --locked` and `target/debug/loop`. Keep a separate `--dir` for experiments with unreleased builds. Contacts, bounded sharing, discovery with `loop add --discover` and fixed commands run in the native executable. Named integrations, inventory, extension search and creation, and GitHub imports use Python 3.10+ on PATH.

## Let Alex use my AI model 100 times today

### 1. Find the provider

If your model provider is already running, use its directory and skip setup. For a new macOS provider, review [the offline model extension](extensions/model/README.md) and its prerequisites. From the Core checkout, try the following.

```sh
provider="$HOME/.loop-offline"
python3 -I -B extensions/model/setup.py --loop target/debug/loop --dir "$provider"
```

The helper checks common local model directories for GGUF files. Use `--scan /path/to/models` to choose a directory. A preview lists candidates without starting a daemon. If there are multiple candidates, pick one with `--model /path/to/model.gguf`. Review the selected file and runtime, then repeat with `--apply`. Setup creates a new dedicated identity and installs the provider with no grants. It never replaces an existing identity or downloads a model. The file header check alone cannot confirm model compatibility. Test a local completion first.

```sh
printf 'Respond with one word.' | loop --dir "$provider" run local/complete
```

### 2. Pair and verify once

If Alex is already in `loop --dir "$provider" contacts`, skip to the share. Otherwise create a private one-use link.

```sh
loop --dir "$provider" invite --link --ttl-hours 1
```

Deliver the link privately. A recipient with a compatible Loop Connect build can open the link, check the displayed fingerprint and confirm pairing. With only Core installed, run `loop join -`, paste the link and press Enter. Personal network invitations use a separate format. Pairing shares device addresses. It grants no capabilities.

Have Alex check the full endpoint ID on their device with `loop --json status`. Compare it with the provider's `peers` output over a trusted channel. Only then save the name.

```sh
loop --dir "$provider" --json peers
loop --dir "$provider" contacts add Alex FULL_ENDPOINT_ID
```

Contacts belong to this provider and bind one local name to one exact device key. A remote computer calling itself Alex cannot acquire a saved contact's privileges. `contacts remove Alex` forgets the label only. Use `loop requests revoke FULL_ENDPOINT_ID ACTION` for an individual direct share or `loop revoke FULL_ENDPOINT_ID` on the provider to end all access for that device. See [individual grants](REQUESTS.md).

### 3. Preview and grant

```sh
loop --dir "$provider" share 'Let Alex use my AI model 100 times today'
loop --dir "$provider" share 'Let Alex use my AI model 100 times today' --apply
```

The first command shows the device, capability, amount, expiry and other access. The second checks the grant revision, applies the limit and reads back the result. An existing grant, including an exhausted one, requires `--replace` to issue a new budget. Retrying with that flag resets the budget. Check `loop access` before repeating a change.

The sentence form recognizes “Let NAME use my TARGET N times today” and “Let NAME use TARGET N times for N hours/minutes/seconds”. Agents can translate other wording into explicit flags. When the amount or expiry is missing, ask for it. Today uses the provider's local midnight. The experimental model has a provider-wide limit of 100 attempts per UTC day, including local checks. A per-contact allowance cannot guarantee available capacity.

For another capability on a normal provider, use its own contacts and exact target name. For example, `loop share health --with Alex --uses 5 --for 2h --apply` preserves unrelated grants and creates an individual permission. A network-managed peer then uses individual access. `loop share` rejects services, pipes, shells and commands accepting additional arguments. For personal access, use `loop allow` on the provider after reviewing the entire service. Each tunnel use covers one connection.

Alex runs `loop map` and can send a prompt through any authorized client.

```sh
printf 'Describe a solar eclipse.' | loop run inference/complete
```

The provider receives the prompt and must stay online. A verification call consumes a use. To exercise this entire flow with two temporary identities and a generated model, run `python3 -I -B extensions/model/smoke.py` on a configured Mac.

## Bind a resource and grant a single action

**Bind** answers who can serve a resource. The network owner signs the provider's key for a namespace such as `model`. **Dial** answers who may call a specific action. The serving device grants a named caller a limited number of attempts before an expiry. Binding alone grants no calls.

Use matching development builds on all participating nodes and a fresh directory for evaluation. Enabling a binding upgrades local state to version 4. Older daemons cannot read it. A withdrawn or expired name stays reserved, which prevents an old permission or another device with the same name taking over. An owner change must reach a provider before it can take effect there. For an immediate stop use the provider's local revoke or cancel the specific running command.

For a new dedicated model provider on a supported Mac, review the [model extension](extensions/model/README.md). Choose a trusted GGUF file. The following creates a new owner network, binds `model` locally for one hour and grants nobody access.

```sh
provider="$HOME/.loop-model-network"
python3 -ISB extensions/model/setup.py --loop target/debug/loop --dir "$provider" \
  --model /absolute/path/to/model.gguf --bind-ttl-secs 3600 --apply
target/debug/loop --dir "$provider" network invite alex --directory
```

`--directory` enrolls Alex in **Other Loop** for Bind route lookup only. Alex never enters Your Loop, never receives automatic personal tool grants and never shares local tools back. Use the standalone pairing flow above if the recipient does not need Bind routes. Deliver a network ticket privately. Join with `loop network join <ticket>` on the caller, then verify Alex's full endpoint ID over a trusted channel. On the provider, use the matching build.

```sh
loop --dir "$provider" contacts add Alex <verified-endpoint-id>
loop --dir "$provider" share 'Let Alex use my AI model 10 times for 10 minutes'
loop --dir "$provider" share 'Let Alex use my AI model 10 times for 10 minutes' --apply
```

Alex can now call the action without knowing the serving machine. The supplied model extension uses `model.complete`.

```sh
loop doctor model.complete
printf '%s' 'One sentence about Saturn.' | loop run --operation-id saturn-01 --stdin model.complete
loop receipt saturn-01 --provider
```

Stop that peer's access with `loop --dir "$provider" revoke alex`. This revokes the entire peer. To withdraw the resource for everyone use `loop --dir "$provider" network unbind model`. To move it, bind the resource to a different member, expose the same fixed actions there and issue fresh grants. Wait for the updated network directory to reach the participants. The caller can keep the same action name.

For an existing owner network, the general form is `loop network bind <resource> <local-or-member> --ttl-secs 3600`. The provider can then run `loop allow alex --only resource.action --max-uses 10 --ttl-secs 600 --keep`. Use an expiry shorter than the remaining Bind. A protected action needs a matching capability ID and a fixed command. It cannot be granted through `--all` or a network-wide share. The provider remains responsible for input validation, model choice, spending and isolation.
