# Reusable provider examples

A provider is the computer that can reach a resource. Install each package once on that computer. Other devices need a Loop connection and a grant for the named target. They need no copy of Python or the adapter.

| Package | Targets | Provider requirements |
| --- | --- | --- |
| [host](host/README.md) | `health`, `docker-status`, `bb` | Machine metrics and optional one-way summary sockets |
| [services](services/README.md) | `supabase`, `obsidian`, `letta-status`, `nats` | Loopback listeners |
| [tunnels](tunnels/README.md) | `ports`, `supabase-api`, `letta` | Two separately grantable TCP listeners |
| [checks](checks/README.md) | `git`, `jobs` | Reviewed development checkouts and executables |

These four examples use Python 3.9+ with its standard library. They reproduce the target names from one development server. Adapt a local copy to your host before installing. Also see the separate [model provider](model/).

## Start with a single read

On the provider, review the manifest, every file it includes, and any referenced external programs. Use a trusted Python installation. The commands below assume a development build with extension support.

```sh
loop extension inspect extensions/host
python3 -I extensions/host/adapter.py health
loop extension install extensions/host
loop extension list
loop access
```

In this example, the paired caller is named `mac`. Share only the host metrics, preserving unrelated grants.

```sh
loop allow mac --only health --keep
```

On the caller, substitute the provider alias shown by `loop map`.

```sh
loop map
loop run hetzner-dev/health
```

To change a package, edit its source, review it again, then run `loop extension update extensions/host`. Recheck `loop access` before sharing again. To retire that package run `loop extension remove host`.

If the provider already has manually exposed targets with these names, use a separate test identity or rename the example targets first. Preserve the working installation and its existing grants until you have verified each replacement. The examples do not install system services, add accounts, expose public ports, or migrate existing jobs.

## Test without server access

```sh
timeout 20 python3 -I extensions/test_adapters.py
```

The tests use disposable local listeners, temporary check definitions and a synthetic Git executable. They do not query an application or a database.


To include the CLI smoke test, point `LOOP_TEST_BINARY` at a locally built Loop binary. From the repository root run the following command.

```sh
LOOP_TEST_BINARY=target/debug/loop timeout 60 python3 -I extensions/test_adapters.py
```

The additional test starts an isolated daemon under a temporary home directory with relays disabled. It redirects every service probe and tunnel to a temporary listener and substitutes a sample repository and check. It installs all four packages, exercises all twelve targets, removes the packages, stops the daemon and deletes its temporary directory.
