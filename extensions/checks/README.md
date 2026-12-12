# Reviewed repository checks

Edit [checks.json](checks.json) before [installing](../README.md). Use provider-owned, trusted Git working trees. Specify absolute repository roots and executable paths. Remove unavailable checks and change the example commands to suit your runtime. Review project scripts, installed dependencies and Git filters since they can execute with the provider account's permissions. The adapter preserves Git ownership checks.

`git` returns a branch, revision and tracked change count for each configured repository. `jobs` accepts exactly `list` or `run NAME`. The caller cannot choose a directory, add flags or supply stdin. The check runs for up to five minutes and returns only its name and exit code. Its stdout and stderr are discarded. Do not put secrets into the package.

```sh
loop run hetzner-dev/git
loop run hetzner-dev/jobs -- list
loop run hetzner-dev/jobs -- run js-check
```

For background work, use the Loop queue on an always-on controller that can reach the provider. Pick a fresh operation ID for each new run.

```sh
loop submit --operation-id check-001 hetzner-dev/jobs -- run python-check
loop job check-001
```

These calls replace the example server's custom `start`, `status` and `log` interface. The controller retains results, and an offline controller pauses queued work. There is no detached process or second job ledger. See [queue behavior](../../DELEGATION.md#queue-on-an-always-on-controller).
