# Host summaries

Run `python3 -I adapter.py health` in this directory for system load and disk use. Linux also reports available memory, uptime and a short CPU sample.

`docker-status` and `bb` read one report each from the fixed Unix sockets in [loop.json](loop.json). An independent exporter must already serve a UTF-8 summary, close the connection within 14 seconds and send at most 32 KiB. For example, a Docker exporter could send one container name and state per line. BB could send the local service state and thread counts. The adapter sends no request bytes. An unavailable socket produces an error. A successful read only confirms that the report arrived.

Only use a dedicated report source whose **entire output** is safe for the recipient. Never point these entries at a Docker daemon, a privileged API, raw logs or a credential store. For hosts without these exporters, remove the two report entries before installing. No Docker group or administrator access is required by this adapter.

See the [installation example](../README.md).
