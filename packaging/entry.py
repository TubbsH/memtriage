"""Entry point for the frozen Windows build (PyInstaller).

One script, two executables sharing one runtime folder:

- ``memtriage.exe``      the desktop app (no console window)
- ``memtriage-cli.exe``  the command line; with ``--volatility`` as its first argument it
                         runs the bundled Volatility 3 instead, which is how both
                         executables run plugins without a separate Python install, and
                         with ``--ghidra-worker`` it runs the Ghidra stage (Ghidra itself
                         is installed separately).
"""

import multiprocessing
import sys
from pathlib import Path


def main() -> int:
    multiprocessing.freeze_support()  # in case a plugin ever uses process parallelism

    if len(sys.argv) > 1 and sys.argv[1] == "--volatility":
        del sys.argv[1]
        sys.argv[0] = "vol"
        from volatility3.cli import main as vol_main
        return vol_main() or 0

    if len(sys.argv) > 1 and sys.argv[1] == "--ghidra-worker":
        from memtriage.ghidra_worker import main as ghidra_main
        return ghidra_main(sys.argv[2:])

    if Path(sys.executable).stem.lower().endswith("-cli"):
        from memtriage.cli import main as cli_main
        return cli_main()

    from memtriage.gui.app import main as gui_main
    return gui_main()


if __name__ == "__main__":
    sys.exit(main())
