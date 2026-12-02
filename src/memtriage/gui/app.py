"""Entry point for the desktop app: ``memtriage-gui [CASE_FOLDER | IMAGE]``."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from memtriage import __version__
from memtriage.gui.main_window import MainWindow

ICON = Path(__file__).with_name("memtriage.ico")


def _set_windows_app_id() -> None:
    """Group taskbar buttons under memtriage's own icon instead of python.exe's."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("memtriage.app")
        except (AttributeError, OSError):
            pass


def self_test(window: MainWindow, case: Path, report: Path, extract_pid: int | None = None
              ) -> int:
    """Used to check a packaged build without showing anything on screen
    (``QT_QPA_PLATFORM=offscreen memtriage.exe --self-test CASE REPORT.json [PID]``).
    With a PID, also extracts that process's executable from inside the windowed app,
    which checks the app → bundled Volatility path."""
    data = {"version": __version__}
    if extract_pid is not None:
        from memtriage.pipeline import extract_executables
        result = extract_executables(case, [extract_pid])
        data["extract"] = {"ok": result.ok, "error": result.error, "rows": result.rows,
                           "command": result.command[:2]}
    ok = window.open_case(case)
    data["opened"] = ok
    if ok:
        view = window.view
        data["flagged"] = [view.proxy.index(r, 2).data() for r in range(view.proxy.rowCount())]
        data["top_title"] = view.detail.title.text()
        data["icon_sizes"] = len(window.windowIcon().availableSizes())
    report.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    _set_windows_app_id()
    app = QApplication.instance() or QApplication([sys.argv[0]])
    app.setApplicationName("memtriage")
    app.setOrganizationName("memtriage")
    app.setApplicationVersion(__version__)
    if ICON.exists():
        app.setWindowIcon(QIcon(str(ICON)))

    window = MainWindow()
    window.setWindowIcon(app.windowIcon())
    if len(argv) in (3, 4) and argv[0] == "--self-test":
        pid = int(argv[3]) if len(argv) == 4 else None
        return self_test(window, Path(argv[1]), Path(argv[2]), pid)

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
