"""Read one field from a synthetic weather station snapshot."""

import json
import sys
from pathlib import Path

station = json.loads(Path(__file__).with_name("station.json").read_text())
if sys.argv[1:] == ["temperature"]:
    print(f"{station['celsius']} C")
elif sys.argv[1:] == ["diagnostics"]:
    print(f"Battery {station['batteryPercent']}%")
else:
    sys.exit("Expected temperature or diagnostics")
