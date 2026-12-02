"""Main window: a start page until a case is open, then the case view."""

from __future__ import annotations

import csv
import os
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from memtriage import __version__
from memtriage.case import Case
from memtriage.gui.analysis import IMAGE_FILTER, AnalyzeDialog, ProgressDialog
from memtriage.gui.case_view import CaseView
from memtriage.gui.theme import plain_label
from memtriage.pipeline import LoadedCase, load_case
from memtriage.scoring import default_config_text, load_config, severity

MAX_RECENT = 8


class StartPage(QWidget):
    def __init__(self, window: MainWindow):
        super().__init__()
        title = QLabel("memtriage")
        font = title.font()
        font.setPointSize(font.pointSize() + 16)
        font.setBold(True)
        title.setFont(font)
        blurb = plain_label("Windows memory triage that explains itself. Analyze a memory "
                            "image with Volatility 3, then see every process ranked by how "
                            "suspicious it is, with the reasons.")
        analyze = QPushButton("Analyze a memory image…")
        analyze.setMinimumHeight(40)
        analyze.clicked.connect(lambda: window.analyze_image())
        open_case = QPushButton("Open a case folder…")
        open_case.setMinimumHeight(40)
        open_case.clicked.connect(window.open_case_dialog)
        buttons = QHBoxLayout()
        buttons.addWidget(analyze)
        buttons.addWidget(open_case)

        self.recent = QListWidget()
        self.recent.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.recent.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.recent.itemActivated.connect(
            lambda item: window.open_case(Path(item.data(Qt.ItemDataRole.UserRole))))
        self.recent_label = QLabel("Recent cases")
        hint = plain_label("Tip: drag a memory image or a case folder onto this window.")
        hint.setEnabled(False)

        inner = QVBoxLayout()
        inner.addWidget(title)
        inner.addWidget(blurb)
        inner.addSpacing(16)
        inner.addLayout(buttons)
        inner.addSpacing(16)
        inner.addWidget(self.recent_label)
        inner.addWidget(self.recent)
        inner.addWidget(hint)
        inner.addStretch(1)
        box = QWidget()
        box.setLayout(inner)
        box.setMaximumWidth(640)
        outer = QHBoxLayout(self)
        outer.addStretch(1)
        outer.addWidget(box, 3)
        outer.addStretch(1)

    def set_recent(self, paths: list[str]):
        self.recent.clear()
        for p in paths:
            path = Path(p)
            item = QListWidgetItem(f"{path.name}    {path.parent}")
            item.setToolTip(p)
            item.setData(Qt.ItemDataRole.UserRole, p)
            self.recent.addItem(item)
        rows = max(1, len(paths))
        self.recent.setFixedHeight(rows * self.recent.sizeHintForRow(0) + 8 if paths else 0)
        self.recent.setVisible(bool(paths))
        self.recent_label.setVisible(bool(paths))


class MainWindow(QMainWindow):
    def __init__(self, settings: QSettings | None = None):
        super().__init__()
        self.settings = settings or QSettings("memtriage", "memtriage")
        self.case: LoadedCase | None = None
        self.config_path: Path | None = None
        self.setAcceptDrops(True)
        self.resize(1360, 860)
        geometry = self.settings.value("geometry")
        if geometry is not None:
            self.restoreGeometry(geometry)

        self.start = StartPage(self)
        self.view = CaseView()
        self.view.status_message.connect(lambda m: self.statusBar().showMessage(m))
        self.stack = QStackedWidget()
        self.stack.addWidget(self.start)
        self.stack.addWidget(self.view)
        self.setCentralWidget(self.stack)
        self.case_info = QLabel()  # permanent: case path and scoring config in use
        self.statusBar().addPermanentWidget(self.case_info)
        self._build_menus()
        self._refresh_recent()
        self._update_title()

    # --- menus -------------------------------------------------------------------------
    def _action(self, menu, text, slot, shortcut=None, needs_case=False):
        action = QAction(text, self)
        action.triggered.connect(slot)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        menu.addAction(action)
        if needs_case:
            self._case_actions.append(action)
        return action

    def _build_menus(self):
        self._case_actions: list[QAction] = []
        file = self.menuBar().addMenu("&File")
        self._action(file, "&Analyze memory image…", lambda: self.analyze_image(), "Ctrl+N")
        self._action(file, "&Open case…", self.open_case_dialog, "Ctrl+O")
        self.recent_menu = file.addMenu("Open &recent")
        file.addSeparator()
        self._action(file, "&Reload case", self.reload_case, "F5", needs_case=True)
        self._action(file, "Re-score with &config…", self.rescore_with_config, "Ctrl+R",
                     needs_case=True)
        self._action(file, "Re-score with &default config", self.rescore_default,
                     needs_case=True)
        file.addSeparator()
        self._action(file, "&Export findings as CSV…", self.export_csv, "Ctrl+E",
                     needs_case=True)
        self._action(file, "Show case folder in &Explorer", self.show_in_explorer,
                     needs_case=True)
        self._action(file, "&Close case", self.close_case, "Ctrl+W", needs_case=True)
        file.addSeparator()
        self._action(file, "E&xit", self.close, "Ctrl+Q")

        view = self.menuBar().addMenu("&View")
        self._action(view, "&Find…", self.view.focus_search, "Ctrl+F", needs_case=True)
        self._action(view, "&Findings", lambda: self.view.tabs.setCurrentIndex(0), "Ctrl+1",
                     needs_case=True)
        self._action(view, "Process &tree", lambda: self.view.tabs.setCurrentIndex(1),
                     "Ctrl+2", needs_case=True)
        self._action(view, "&Plugins", lambda: self.view.tabs.setCurrentIndex(2), "Ctrl+3",
                     needs_case=True)

        help_ = self.menuBar().addMenu("&Help")
        self._action(help_, "Save default scoring config…", self.save_default_config)
        self._action(help_, "&About memtriage", self.about)
        self._update_actions()

    def _update_actions(self):
        for action in self._case_actions:
            action.setEnabled(self.case is not None)

    def _update_title(self):
        if self.case:
            image = Path(self.case.manifest.get("image", {}).get("path", "")).name
            self.setWindowTitle(f"{image or self.case.root.name} — memtriage")
        else:
            self.setWindowTitle("memtriage")

    # --- recent cases ------------------------------------------------------------------
    def _recent(self) -> list[str]:
        value = self.settings.value("recent", [])
        if isinstance(value, str):
            value = [value]
        return [p for p in (value or []) if Case(Path(p)).exists()]

    def _remember(self, root: Path):
        recent = [str(root)] + [p for p in self._recent() if Path(p) != root]
        self.settings.setValue("recent", recent[:MAX_RECENT])
        self._refresh_recent()

    def _refresh_recent(self):
        recent = self._recent()
        self.start.set_recent(recent)
        self.recent_menu.clear()
        for p in recent:
            action = self.recent_menu.addAction(p)
            action.triggered.connect(lambda _=False, p=p: self.open_case(Path(p)))
        self.recent_menu.setEnabled(bool(recent))

    # --- opening and analyzing ---------------------------------------------------------
    def open_case_dialog(self):
        path = QFileDialog.getExistingDirectory(self, "Open a memtriage case folder")
        if path:
            self.open_case(Path(path))

    def open_case(self, root: Path, config: dict | None = None) -> bool:
        if not Case(root).exists():
            QMessageBox.warning(self, "memtriage",
                                f"{root}\nis not a memtriage case (no manifest.json).")
            return False
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            loaded = load_case(root, config or self._config())
        except Exception as exc:  # noqa: BLE001 (show any parse problem, never crash)
            QGuiApplication.restoreOverrideCursor()
            QMessageBox.critical(self, "Could not open case", f"{root}\n\n{exc}")
            return False
        QGuiApplication.restoreOverrideCursor()
        self._show_case(loaded)
        self._remember(loaded.root)
        return True

    def _config(self) -> dict:
        return load_config(self.config_path)

    def _show_case(self, loaded: LoadedCase):
        self.case = loaded
        self.view.set_case(loaded)
        self.stack.setCurrentWidget(self.view)
        self._update_actions()
        self._update_title()
        flagged = sum(1 for f in loaded.scores.findings if f.score > 0)
        config = self.config_path.name if self.config_path else "default scoring"
        self.case_info.setText(f"{loaded.root}   ·   {flagged} flagged   ·   {config}")

    def analyze_image(self, image: Path | None = None):
        dialog = AnalyzeDialog(self, image=image)
        if dialog.exec() != AnalyzeDialog.DialogCode.Accepted or dialog.request() is None:
            return
        request = dialog.request()
        self.config_path = request.config_path
        progress = ProgressDialog(request, self)
        progress.exec()
        outcome = progress.outcome
        if outcome is None:
            return  # error already shown
        if outcome.loaded:
            self._show_case(outcome.loaded)
            self._remember(outcome.loaded.root)
        elif outcome.cancelled and outcome.results:
            answer = QMessageBox.question(
                self, "Analysis cancelled",
                "Open the results from the plugins that finished? Rules that need the "
                "others will be marked as not checked.")
            if answer == QMessageBox.StandardButton.Yes:
                self.open_case(request.case_root)

    def reload_case(self):
        if self.case:
            self.open_case(self.case.root)

    def rescore_with_config(self):
        path, _ = QFileDialog.getOpenFileName(self, "Scoring config", "",
                                              "YAML (*.yaml *.yml);;All files (*)")
        if not path:
            return
        try:
            config = load_config(Path(path))
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Scoring config", str(exc))
            return
        self.config_path = Path(path)
        self.open_case(self.case.root, config)

    def rescore_default(self):
        self.config_path = None
        self.open_case(self.case.root)

    def close_case(self):
        self.case = None
        self.stack.setCurrentWidget(self.start)
        self._update_actions()
        self._update_title()
        self.statusBar().clearMessage()
        self.case_info.setText("")

    # --- misc actions ------------------------------------------------------------------
    def export_csv(self):
        default = str(self.case.root / "findings.csv")
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", default, "CSV (*.csv)")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["score", "severity", "process", "pid", "ppid", "rule", "weight",
                             "reason"])
            for f in self.case.scores.findings:
                p, sev = f.process, severity(f.score, self.case.config)
                for s in f.signals or [None]:
                    writer.writerow([f.score, sev, p.name, p.pid, p.ppid,
                                     s.id if s else "", s.weight if s else "",
                                     s.reason if s else ""])
        self.statusBar().showMessage(f"Exported {path}")

    def show_in_explorer(self):
        root = str(self.case.root)
        if sys.platform == "win32":
            os.startfile(root)
        else:
            subprocess.Popen(["xdg-open" if sys.platform != "darwin" else "open", root])

    def save_default_config(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save default scoring config",
                                              "scoring.yaml", "YAML (*.yaml)")
        if path:
            Path(path).write_text(default_config_text(), encoding="utf-8")
            self.statusBar().showMessage(f"Saved {path}. Edit it, then File → Re-score "
                                         f"with config…")

    def about(self):
        QMessageBox.about(
            self, "About memtriage",
            f"memtriage {__version__}\n\nExplainable Windows memory triage built on "
            f"Volatility 3.\nhttps://github.com/TubbsH/memtriage\n\nMIT License")

    # --- drag and drop -----------------------------------------------------------------
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):
        urls = event.mimeData().urls()
        if not urls:
            return
        path = Path(urls[0].toLocalFile())
        if path.is_dir():
            self.open_case(path)
        elif path.is_file():
            self.analyze_image(path)

    def closeEvent(self, event):
        self.settings.setValue("geometry", self.saveGeometry())
        super().closeEvent(event)


__all__ = ["IMAGE_FILTER", "MainWindow", "QApplication"]
