"""Entry point for the desktop app: ``memtriage-gui [CASE_FOLDER]``."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from memtriage import __version__
from memtriage.gui.main_window import MainWindow


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    app = QApplication.instance() or QApplication([sys.argv[0]])
    app.setApplicationName("memtriage")
    app.setOrganizationName("memtriage")
    app.setApplicationVersion(__version__)

    window = MainWindow()
    window.show()
    if argv:
        target = Path(argv[0])
        if target.is_dir():
            window.open_case(target)
        elif target.is_file():
            window.analyze_image(target)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
