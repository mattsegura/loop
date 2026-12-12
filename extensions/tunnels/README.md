# Private development tunnels

`ports` prints example commands for configured targets, independent of the caller's grants. It opens no connections. Replace `PEER` with the provider's alias. The caller can choose another unused local port.

```sh
loop tunnel PEER/supabase-api --listen 127.0.0.1:54331
loop tunnel PEER/letta --listen 127.0.0.1:4501
```

Each command runs in its own terminal until stopped. The example upstream addresses are in [loop.json](loop.json). Verify them before [installation](../README.md).

Grant each TCP target only to a peer trusted with the **whole listener**, including any unauthenticated routes. Loop forwards bytes and the application enforces its own authentication. A service that trusts localhost may allow writes or administrative operations through the tunnel. Use [service probes](../services/README.md) when the caller only needs status.
