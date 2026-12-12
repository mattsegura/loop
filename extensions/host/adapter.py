"""Health metrics and two owner-provided, one-way local summary sockets."""

import json
import os
import shutil
import socket
import sys
import time
from pathlib import Path


def health():
    disk = shutil.disk_usage("/")
    metrics = {
        "load": os.getloadavg(),
        "diskFreeBytes": disk.free,
        "diskUsedBytes": disk.used,
        "diskTotalBytes": disk.total,
    }
    if sys.platform == "linux":

        def cpu():
            values = [
                int(v)
                for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
            ]
            return sum(values), values[3] + values[4]

        with Path("/proc/meminfo").open() as info:
            for line in info:
                name, value = line.split(":", 1)
                if name in ("MemTotal", "MemAvailable"):
                    metrics[name + "Bytes"] = int(value.split()[0]) * 1024
        metrics["uptimeSeconds"] = float(Path("/proc/uptime").read_text().split()[0])
        total, idle = cpu()
        time.sleep(0.3)
        end, rest = cpu()
        if end > total:
            metrics["cpuBusyPercent"] = round(
                100 * (1 - (rest - idle) / (end - total)), 1
            )
    return metrics


def report(path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(14)
        sock.connect(path)
        with sock.makefile("rb") as stream:
            data = stream.read(32769)
    if not data or len(data) > 32768:
        raise SystemExit("Expected a summary of 1 to 32768 bytes")
    return {"summary": data.decode().splitlines()}


def main(args):
    if args == ["health"]:
        return health()
    if len(args) == 2 and args[0] == "report" and Path(args[1]).is_absolute():
        return report(args[1])
    raise SystemExit("Invalid health target")


if __name__ == "__main__":
    try:
        print(json.dumps(main(sys.argv[1:])))
    except (OSError, ValueError):
        sys.exit("Metrics or local summary unavailable. Check provider setup.")
