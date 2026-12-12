# Extend your Loop

An extension is a reviewed local directory that registers one or more ordinary Loop capabilities on the computer that runs them. Other devices need a grant and a client. They never install the provider's code.

## Try it

From a checkout of this repository, use a matching CLI and daemon. Use a fresh test directory if an existing provider already exposes these names.

```sh
loop extension inspect ./extensions/host
loop up
loop extension install ./extensions/host
loop extension list
loop run local/health
loop access
```

Inspection works offline and prints the resolved manifest, copied file names, and SHA-256 digest. Read the actual files and review every program, argument and address. To require the exact reviewed digest, use `loop extension install DIR --digest SHA256` or `loop extension update DIR --digest SHA256`, substituting the digest from inspection. For a Git package, check out a trusted revision first and use the directory containing its `loop.json`. The installer never fetches code, installs dependencies, or runs setup scripts.

`loop add --check DIR` and `loop add DIR` are shortcuts for inspecting and installing a package. A single manifest file still uses the original [command format](DELEGATION.md).

To share just the health check with a paired device called `laptop`, run `loop allow laptop --only health --keep` on the provider. From the laptop, run `loop map` and then `loop run workstation/health`, replacing `workstation` with the provider's name. The current folder scope still applies.

## Reuse a connected app

Start on the computer that already has the app or service. The owner workflow uses Python 3.10+ and a matching development build. Other devices need only their Loop client.

```sh
loop add doop
loop add doop --from pi:loop
loop add doop --from pi:loop --only get_guide --review ./doop-review
```

1. The first command looks for existing targets, executables, macOS application bundles, skills and configured MCP servers. It also accepts `loop add 'Add Doop to my Loop'`. A matching file or directory keeps its usual manifest or package meaning. Discovery never launches an app or server. An unavailable Core map appears as `existing: null`.
2. Select a trusted registration using `agent:server`. The second command contacts the selected service or starts its configured stdio process. In this example Pi's `loop` registration points to Loop Cloud. Connection names match whole leading words, so “Doop” finds “Doop Design”. Use `--connection doop_design` to resolve an ambiguous match. For a directly registered MCP server, use its own name, such as `--from pi:design`.
3. Review the selected tool names, required inputs, provider hints, configured executable or HTTPS origin, and the generated files. Tool hints are advisory. A caller can supply **any arguments the selected tool accepts**. Use `--only first,second` to select more than one. Use `--all-tools` only when you intend to include the entire current list, including writes. The list is frozen at review time. New tools never become available automatically.

Install after review, replacing `REVIEWED_SHA256` with the digest from the preview. Use a running provider and the same Loop directory for each step.

```sh
loop add doop --from pi:loop --only get_guide --digest REVIEWED_SHA256
loop target inspect doop
loop access
```

Test the target through the provider's Core MCP server with `loop_search({"inspect":"local/doop"})`. Check the tool schema. To let a paired device named `laptop` use this example for ten minutes, run `loop allow laptop --only doop --keep --ttl-secs 600`. On that device, with a provider named `studio`, use these calls.

```text
loop_search({"inspect":"studio/doop"})
loop_run({"target":"studio/doop","mcpTool":"get_guide","arguments":{"topic":"doop-instructions"}})
```

Check `loop network status` before installing. Personal mode shares eligible extension targets immediately with your devices. A pipe grant applies to the connection. A single connection can carry many calls. To withdraw just this integration and its grants, run `loop extension remove doop`. The source registration and app are left in place.

### Source and trust boundaries

- Supported user registries are Pi, Claude Code, Cursor, OpenCode (JSON) and Codex (TOML, Python 3.11+). Discovery reports unreadable registries. The bridge accepts a fixed HTTPS URL without credentials in the URL, query or fragment, with optional bearer authorization. It also supports installed stdio servers with an absolute executable and fixed arguments. Review the original local command before selecting it. A project configuration is never used as a provider registration.
- A Loop Cloud registration at `https://useloop.sh/mcp` uses the existing profile and Cloud policies. The bridge selects one connection, restricts tool names, and blocks vault interpolation in caller arguments. It never exposes the Cloud management interface. A desktop app or instruction file without a callable interface is a discovery hint.
- The generated package stores references and fingerprints. The provider rereads its registration locally. It must stay online and signed in. The bridge checks the registration, Cloud destination and selected tool definitions again before use. It starts a fresh upstream session per request, so use tools that work across sessions. Changes to local programs or upstream behavior can still occur without a schema change.
- After a credential rotation or source change, review a fresh directory and run `loop extension update NEW_DIR --digest REVIEWED_SHA256`. Updates clear existing grants. If a call has an unknown outcome, verify it at the source before retrying.

## Write a package

Save this as `loop.json` in an otherwise empty directory. This example needs only the system echo executable.

```json
{
  "schemaVersion": 1,
  "name": "greeting",
  "version": "1.0.0",
  "targets": [
    {
      "kind": "cmd",
      "name": "hello",
      "description": "Return a fixed greeting",
      "program": "/bin/echo",
      "fixedArgs": ["Hello from Loop"],
      "noArgs": true,
      "capability": {"id": "demo.hello", "effect": "readOnly", "safeToRetry": true}
    }
  ]
}
```

Run `loop extension inspect .`, `loop extension install .`, then `loop run local/hello`. Change the greeting and version, review it again, and use `loop extension update .`. Use `loop extension remove greeting` to unregister the package and discard the managed copy.

### Version 1

The package requires `schemaVersion` equal to 1, a lowercase `name`, a nonempty `version` string and 1–64 `targets`. Versions are labels. An explicit update can also restore an older revision. Each target needs a unique lowercase `name`, a single-line `description`, and a `kind`. Optional `capability` metadata follows [the existing capability format](DELEGATION.md). It describes behavior without granting rights.

| Kind | Configuration | What access permits |
|---|---|---|
| `cmd` | `program`, optional `fixedArgs`, optional `timeoutSecs` (1–3600, default 60) | Fixed invocation with stdin. Extra arguments are disabled by default. To allow them, specify `allowedSubcommands` and omit `noArgs`. The adapter must check all arguments after the first and validate stdin. |
| `pipe` | `program`, optional `fixedArgs` | Full bidirectional process stream, including every operation the underlying server permits. |
| `tcp` | `address`, for example `127.0.0.1:4500` | Entire loopback service protocol. The service still enforces its own authentication. |

Use an absolute system executable, an executable name found on PATH, or a bundled executable such as `./adapter`. A `fixedArgs` entry beginning with `./` also points to a bundled file. For example, `"program": "python3", "fixedArgs": ["-I", "./adapter.py"]` runs the copied script. The CLI and daemon must resolve the same executable path. A system dependency can change independently of the package.

Loop copies `loop.json`, optional `README.md` and `SKILL.md`, referenced bundled files, and the additional filenames in a top-level `files` array such as `["checks.json"]`. Use regular, non-hidden files directly in the package root. Nested paths, symbolic links and PEM files are rejected. The manifest limit is 64 KiB. Additional files are limited to 128 and 4 MiB combined. Keep credentials and mutable data outside the package. Treat the managed directory as disposable.

## Ownership and updates

- Installation registers all targets together in one local daemon state transaction. It fails on a name collision. Use `loop extension list` to see installed names, versions, target names, snapshot IDs and digests. Machine-readable output is available with `loop --json extension list`.
- Editing the source directory leaves the installed copy unchanged. Update replaces the entire owned set, clears its old grants and disconnects affected peers. Personal sharing applies to eligible new targets. Recheck `loop access` and renew individual grants as needed. Removal follows the same revocation rule. Ordinary expose and unexpose commands cannot replace a managed target.
- Snapshots live under `<data-dir>/extensions/<snapshot-id>/`. Installation and update compare the CLI and daemon's digest of the source files and resolved manifest. This catches changes between those reads. It does not authenticate the author or continuously monitor a running installation. Back up the whole private data directory together with state before migrating.
- Treat extensions as trusted code. They inherit the provider process's OS permissions. A narrow name or descriptive metadata cannot sandbox a program. For sensitive resources, use a separate operating system identity with only the rights needed. Run and verify a harmless local request before granting access.

See the [example extensions](extensions/) for service checks, tunnels and other providers.

## Agent requests

On a local management connection, use `loop_search` with query `loop/extension.` and inspect each operation's schema. `loop/extension.list` shows packages whose targets are all visible in this workspace. A client pinned to a remote peer cannot administer packages.

The agent can request `loop/extension.install` or `loop/extension.update` through `loop_run` with an absolute `source` directory on the provider and the `digest` from offline inspection. For `loop/extension.remove`, supply the installed package's `name`. The owner independently reviews the files and digest on the provider and decides in `loop approvals`. The requesting agent resumes the approved operation in its original session. A change to the reviewed state revision or package contents invalidates the pending install. Inspect again before requesting a new approval.

Package installation grants no remote access. Share named targets separately after a local check. A package's scripts execute with the provider's OS access, so review dependencies and isolate providers that handle sensitive resources.

## Find, create and import packages

These owner CLI helpers use Python 3.10+. They are optional. Local inspection and installation of a reviewed directory remain native Rust operations.

```sh
loop extension find health
loop extension find weather --root ./examples
loop extension find docker --github
loop extension create greeting --description 'Return a greeting' --output ./greeting -- /bin/echo hello
loop add --check ./greeting
loop add ./greeting
```

Discovery searches `./extensions`, `~/.loop/packages`, or the directories specified with repeated `--root`. It checks each root and its immediate children. Installed packages are reported separately. `--github` also sends the search words to GitHub and lists up to ten public repositories tagged `loop-extension`. Results are unverified suggestions. Avoid private query terms.

Creation wraps one fixed executable and its arguments in a new package. It validates the manifest without executing the command. Check stdin handling before sharing. Use a narrow adapter if the program reads commands on stdin. Keep secrets out of fixed arguments and manifests.

For a public GitHub repository, substitute the owner, repository, revision and package path below. Prefer a full commit ID. Omit `--path` when the package is at the repository root.

```sh
loop add github:OWNER/REPO@REVISION --path extensions/host --review ./review-host
loop add github:OWNER/REPO@REVISION --path extensions/host --digest REVIEWED_SHA256
```

Without a digest, the first command only previews the package. Review the copied files, any external executable, and the digest first. With a digest, the second command downloads again and refuses to install changed contents. Alternatively install the reviewed directory offline with `loop extension install ./review-host --digest REVIEWED_SHA256`. To update an existing package from GitHub, add `--update` with a newly reviewed digest. Updates withdraw grants. Imports accept flat files from a single selected directory and reject links, unsafe paths and archives above 16 MiB compressed or expanded.
