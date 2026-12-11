"""Report one fixed stock fixture. No caller-controlled paths, options, or stdin."""
import sys
from pathlib import Path

if sys.argv[1:]:
    sys.exit("stock-report takes no arguments")
sys.stdout.write(Path(__file__).with_name("stock.json").read_text(encoding="utf-8"))
