# Service probes

Review the fixed arguments in [loop.json](loop.json) and change the example port or route for each service on this provider. Remove entries you do not use. All probes connect to `127.0.0.1`.

| Target | Test |
| --- | --- |
| `supabase` | HTTP 2xx on the Auth health route |
| `obsidian` | CouchDB returns HTTP 2xx or an explicit 401 authentication challenge |
| `letta-status` | HTTP 2xx on the Letta Code health route |
| `nats` | The server sends the NATS protocol greeting |

A 401 establishes reachability only. These probes do not verify note sync, database access or agent workflows. They return no HTTP bodies, follow no redirects and send no credentials. Callers cannot choose a URL.

From this directory, `python3 -I adapter.py http 4500 /healthz` tests a local Letta listener. See [installation](../README.md) and the separate [tunnel package](../tunnels/README.md) for full service access.
