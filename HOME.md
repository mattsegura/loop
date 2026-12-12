# My Loop

Run `loop home` in a workspace to see the devices, agents and other Loops you can reach. The owner view includes paired devices that have no shared actions, local resources, actions offered by remote providers and grants issued by this device. The development daemon must be running.

```sh
loop home
loop --json home
loop home --name "Studio Loop"
```

Each Loop ID has a local display name in the selected data directory’s private `home.json`. Renaming a network leaves your standalone name intact. Leaving it restores the previous device name. The first rename or import converts an older single-name file to per-ID preferences and preserves its saved entry. Devices, contacts and display names are separate. Confirm full endpoint IDs before choosing who receives a share. A grant is checked by the provider each time it is used.

## How identity works

- A standalone device gets a stable ID from its public key. A member connected solely for directory access keeps its device identity.
- Personal members of the same network get a common ID derived from the original signing key and network generation. Each device keeps its own keys and permissions. A signed ownership transfer preserves this ID.
- Each data directory supports one active network. Joining a second network requires leaving the first. Each new network has its own generation. A previously unnamed ID displays **My Loop**.
- Networks with [offline ownership](TASKS.md) derive the ID from the pinned offline root and the network generation. This keeps the ID stable through renewal, transfer and offline recovery. Enrolling an existing network or upgrading an enrolled network from an earlier development build changes the ID once. Set a local name again or import a fresh signed copy. The earlier name remains under the previous ID.
- A voluntary departure can leave a separately granted action available to the former member. Check outgoing grants after departure. Use `loop revoke <peer>` to block that peer on this device.
- The ID groups the view. It confers no rights. Pairing, per-device grants and membership verification remain separate.

## Share the owner's display name

For devices already enrolled as personal members of the same network, the current network owner can export a signed copy of its name.

```sh
loop home --export > studio-name.json
```

Transfer that file to the other device using a private channel of your choice. The file contains the name, Loop ID, public owner endpoint, roster revision, issue time and signature. It excludes connections, requests, contacts and grants.

On the receiving device, review the name before replacing your local preference.

```sh
loop home --import studio-name.json
```

The recipient checks the owner's signature against its current membership roster. A different Loop, changed owner or changed roster revision requires a fresh export. The copy expires after 24 hours and may be at most five minutes ahead of the receiving clock. A timestamp at or before the last import or local rename is rejected. If the devices disagree, check their clocks and network revisions before exporting again.

Importing a name updates only this device. Later changes require a new export and import.

## Restricted views

Inside a scoped workspace, Home lists visible actions and omits the full owner identity, contact bindings and outgoing permissions. Renaming, exporting and importing are disabled there. Agents can use `loop_search({"home":true})` for a grouped view based on their existing map. A pinned client keeps its peer filter. The agent view always omits owner information.

The `incoming` list reflects remote actions visible at discovery time. An unreachable device may have no entries. The `outgoing` list reports current grants from the local provider, including limits. Cloud connections and permissions remain separate.

## Verify with disposable identities

```sh
cargo build --locked
python3 -ISB conformance/home.py target/debug/loop
```

The exercise uses disposable groups of two to four devices with relays disabled. It covers signed names, transfer, offline recovery, restricted visibility, contact aliases, limited grants, departure, network changes, directory guests and revocation.
