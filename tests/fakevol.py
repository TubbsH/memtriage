"""Stand-in for Volatility 3 used in tests: replays recorded JSON from tests/fixtures.

Prints fixtures/<plugin name>.json (e.g. windows.pslist.json). A plugin with no fixture
fails the way Volatility does: message on stderr, non-zero exit.
"""

import sys
import time
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"

args = sys.argv[1:]
plugin = next((a for a in args if a.startswith("windows.")), None)

if plugin == "windows.slow":  # hangs, so tests can cancel or time it out
    time.sleep(60)
fixture = FIXTURES / f"{plugin}.json"

if plugin is None or not fixture.exists():
    print(f"Volatility 3 Framework\nUnsatisfied requirement for plugin {plugin}", file=sys.stderr)
    sys.exit(1)

if "--dump" in args and "-o" in args:
    out = Path(args[args.index("-o") + 1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "pid.4242.vad.0x1f0000-0x1fffff.dmp").write_bytes(b"MZ\x90\x00" + b"\x00" * 60)

sys.stdout.write(fixture.read_text(encoding="utf-8"))
