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
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from memtriage import __version__
from memtriage.case import Case
from memtriage.ghidra import find_ghidra, is_ghidra_dir
from memtriage.gui.analysis import (
    IMAGE_FILTER,
    AnalyzeDialog,
    ProgressDialog,
    run_with_progress,
)
from memtriage.gui.case_view import CaseView
from memtriage.gui.theme import mono_font, plain_label
from memtriage.pipeline import LoadedCase, analyze_files, extract_executables, load_case
from memtriage.quarantine import (
    QuarantineError,
    delete_process,
    dumped_regions,
    list_quarantine,
    quarantine_process,
    read_log,
    restore_process,
)
from memtriage.scoring import default_config_text, load_config, severity
from memtriage.timeline import safe_cell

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
        self.view.detail.quarantine_requested.connect(lambda pid: self.quarantine_pids([pid]))
        self.view.detail.restore_requested.connect(lambda pid: self.restore_pids([pid]))
        self.view.detail.extract_requested.connect(lambda pid: self.extract_pids([pid]))
        self.view.detail.ghidra_requested.connect(lambda pid: self.ghidra_pids([pid]))
        self.view.detail.lookup_requested.connect(lambda pid: self.lookup_pids([pid]))
        self.view.detail.delete_requested.connect(lambda pid: self.delete_pids([pid]))
        self.view.detail.ghidra_available = self.ghidra_dir() is not None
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
        self._action(file, "Export &report…", self.export_report, "Ctrl+P",
                     needs_case=True)
        self._action(file, "Export &timeline (Timesketch / Plaso)…", self.export_timeline,
                     "Ctrl+T", needs_case=True)
        self._action(file, "&Export findings as CSV…", self.export_csv, "Ctrl+E",
                     needs_case=True)
        self._action(file, "Export ATT&&CK &Navigator layer…", self.export_attack_layer,
                     needs_case=True)
        self._action(file, "Export &STIX indicators…", self.export_stix, needs_case=True)
        self._action(file, "Show case folder in &Explorer", self.show_in_explorer,
                     needs_case=True)
        self._action(file, "&Close case", self.close_case, "Ctrl+W", needs_case=True)
        file.addSeparator()
        self._action(file, "E&xit", self.close, "Ctrl+Q")

        quarantine = self.menuBar().addMenu("&Quarantine")
        self._action(quarantine, "Quarantine all &critical and high…",
                     lambda: self.quarantine_pids(self._pids_at_least("high")), needs_case=True)
        self._action(quarantine, "Quarantine all &flagged…",
                     lambda: self.quarantine_pids(self._pids_at_least("low")), needs_case=True)
        self._action(quarantine, "&Restore everything…", self.restore_all, needs_case=True)
        self._action(quarantine, "&Delete all quarantined files…", self.delete_quarantined,
                     needs_case=True)
        quarantine.addSeparator()
        self._action(quarantine, "Quarantine &log", self.show_quarantine_log, needs_case=True)

        tools = self.menuBar().addMenu("&Tools")
        self._action(tools, "Analyze critical and high processes with &Ghidra…",
                     lambda: self.ghidra_pids(self._pids_at_least("high")), needs_case=True)
        self._action(tools, "&Look up fingerprints of critical and high processes…",
                     lambda: self.lookup_pids(self._pids_at_least("high")), needs_case=True)
        tools.addSeparator()
        self._action(tools, "Ghidra &folder…", self.choose_ghidra_dir)
        self._action(tools, "Fingerprint lookup &keys…", self.edit_lookup_keys)
        tools.addSeparator()
        self._action(tools, "Compare with &baseline…", self.choose_baseline, needs_case=True)
        self._action(tools, "Stop comparing with baseline", self.clear_baseline,
                     needs_case=True)
        self._action(tools, "Create baseline from this case…", self.create_baseline,
                     needs_case=True)
        self._action(tools, "Compare with another &case…", lambda: self.compare_with_case(),
                     needs_case=True)
        self._action(tools, "Check against &indicator lists…", self.choose_iocs,
                     needs_case=True)
        self._action(tools, "Stop checking indicator lists", self.clear_iocs,
                     needs_case=True)
        self._action(tools, "&YARA rules folder…", self.choose_yara_dir)
        self._action(tools, "&Re-scan extracted files (imports, strings, YARA)",
                     self.rescan_files, needs_case=True)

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
        dialog = AnalyzeDialog(self, image=image, ghidra_dir=self.ghidra_dir())
        if dialog.exec() != AnalyzeDialog.DialogCode.Accepted or dialog.request() is None:
            return
        request = dialog.request()
        request.yara_dirs = self.yara_dirs()
        self.config_path = request.config_path
        progress = ProgressDialog(request, self)
        progress.exec()
        outcome = progress.outcome
        if outcome is None:
            return  # error already shown
        if outcome.loaded:
            self._show_case(outcome.loaded)
            self._remember(outcome.loaded.root)
            self.offer_quarantine()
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

    # --- quarantine --------------------------------------------------------------------
    QUARANTINE_NOTE = ("This only affects the files memtriage extracted into the case folder. "
                       "It does not touch the computer the memory image came from.")

    def _pids_at_least(self, level: str) -> list[int]:
        order = ["low", "medium", "high", "critical"]
        keep = set(order[order.index(level):])
        return [f.process.pid for f in self.case.scores.findings
                if severity(f.score, self.case.config) in keep]

    def _raw_counts(self, pids) -> dict[int, int]:
        counts = {}
        for pid in pids:
            raw, _ = dumped_regions(self.case.root, self.case.snapshot, pid)
            if raw:
                counts[pid] = raw
        return counts

    def offer_quarantine(self, pids: list[int] | None = None):
        """After an analysis or extraction: report first, then offer (never force)
        quarantine."""
        counts = self._raw_counts(self._pids_at_least("high") if pids is None else pids)
        if not counts:
            return
        files = sum(counts.values())
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle("Suspicious memory extracted")
        who = ("critical/high " if pids is None else "") + \
            f"process{'es' if len(counts) != 1 else ''}"
        box.setText(f"{len(counts)} {who} left {files} extracted "
                    f"file{'s' if files != 1 else ''} (executables and injected memory) in "
                    f"the case folder as raw files that may contain working malware.")
        box.setInformativeText(
            "Quarantine defangs them so they can't run and antivirus won't delete the "
            "evidence. You can still view them here and restore them at any time.\n\n"
            + self.QUARANTINE_NOTE)
        q = box.addButton("Quarantine them", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Keep as is", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is q:
            self.quarantine_pids(list(counts), confirm=False)

    def quarantine_pids(self, pids: list[int], confirm: bool = True):
        if not self.case:
            return
        counts = self._raw_counts(pids)
        if not counts:
            QMessageBox.information(self, "Quarantine",
                                    "There are no raw extracted files to quarantine "
                                    "for the selected process(es).")
            return
        files = sum(counts.values())
        if confirm:
            names = ", ".join(f"{self.case.snapshot.processes[p].name} ({p})"
                              for p in list(counts)[:6]) + (" …" if len(counts) > 6 else "")
            answer = QMessageBox.question(
                self, "Quarantine extracted memory?",
                f"Quarantine {files} extracted file{'s' if files != 1 else ''} from "
                f"{names}?\n\nThey will be defanged and moved to quarantine/ in the case "
                f"folder. You can restore them at any time.\n\n{self.QUARANTINE_NOTE}")
            if answer != QMessageBox.StandardButton.Yes:
                return
        done, errors = 0, []
        for pid in counts:
            finding = next((f for f in self.case.scores.findings if f.process.pid == pid), None)
            reason = (f"score {finding.score}: " + "; ".join(s.id for s in finding.signals)
                      if finding else None)
            try:
                done += len(quarantine_process(self.case.root, self.case.snapshot, pid, reason))
            except (QuarantineError, OSError) as exc:
                errors.append(f"PID {pid}: {exc}")
        self.reload_case()
        if errors:
            QMessageBox.warning(self, "Quarantine", "Some files were not quarantined:\n"
                                + "\n".join(errors))
        self.statusBar().showMessage(f"Quarantined {done} file{'s' if done != 1 else ''}.")

    def restore_pids(self, pids: list[int]):
        if not self.case:
            return
        answer = QMessageBox.question(
            self, "Restore quarantined memory?",
            "Write the original bytes back to dumps/ as raw files? They may contain working "
            "malware, and antivirus may delete them.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        done, errors = 0, []
        for pid in pids:
            try:
                done += len(restore_process(self.case.root, self.case.snapshot, pid))
            except (QuarantineError, OSError) as exc:
                errors.append(f"PID {pid}: {exc}")
        self.reload_case()
        if errors:
            QMessageBox.warning(self, "Restore", "\n".join(errors))
        self.statusBar().showMessage(f"Restored {done} file{'s' if done != 1 else ''}.")

    def extract_pids(self, pids: list[int]):
        """Extract executables on demand (background thread, cancellable), then offer
        quarantine for what was extracted."""
        if not self.case or not pids:
            return
        root, config, yara_dirs = self.case.root, self.case.config, self.yara_dirs()

        def work(cancel):
            res = extract_executables(root, pids, cancel=cancel)
            if res.ok and not cancel.is_set():  # imports, strings, YARA (fast)
                analyze_files(root, pids, config=config, yara_dirs=yara_dirs)
            return res

        result = run_with_progress(
            self, "Extracting executable…",
            f"Extracting the executable of {len(pids)} process"
            f"{'es' if len(pids) != 1 else ''} from the memory image…", work)
        if result is None:
            return  # cancelled or crashed (already reported)
        self.reload_case()
        if not result.ok:
            QMessageBox.warning(self, "Extract executable",
                                f"Volatility could not extract it:\n{result.error}")
            return
        got = [e for e in self.case.snapshot.executables if e.pid in pids]
        if not got:
            QMessageBox.information(
                self, "Extract executable",
                "Volatility ran but wrote no executable (the process may have exited, or "
                "its memory was paged out).")
            return
        self.offer_quarantine(pids)

    def delete_pids(self, pids: list[int]):
        """Permanently delete the extracted files of ``pids`` after a clear confirmation."""
        if not self.case:
            return
        counts = {}
        for pid in pids:
            raw, quarantined = dumped_regions(self.case.root, self.case.snapshot, pid)
            if raw + quarantined:
                counts[pid] = raw + quarantined
        if not counts:
            QMessageBox.information(self, "Delete", "There are no extracted files to delete "
                                    "for the selected process(es).")
            return
        files = sum(counts.values())
        names = ", ".join(f"{self.case.snapshot.processes[p].name} ({p})"
                          for p in list(counts)[:6]) + (" …" if len(counts) > 6 else "")
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle("Delete extracted files permanently?")
        box.setText(f"Permanently delete {files} extracted file{'s' if files != 1 else ''} "
                    f"from {names}?\n\nThis cannot be undone.")
        box.setInformativeText(
            "The files are overwritten, then deleted. Their SHA-256 fingerprints, sizes "
            "and origins stay in the quarantine log, and their analysis (imports, strings, "
            "Ghidra) stays in the case, so the findings remain. On SSDs, overwriting does "
            "not guarantee the old bytes are unrecoverable.\n\n" + self.QUARANTINE_NOTE)
        delete = box.addButton("Delete permanently", QMessageBox.ButtonRole.DestructiveRole)
        cancel = box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(cancel)
        box.exec()
        if box.clickedButton() is not delete:
            return
        done, errors = 0, []
        for pid in counts:
            try:
                done += len(delete_process(self.case.root, self.case.snapshot, pid,
                                           reason="deleted by analyst"))
            except (QuarantineError, OSError) as exc:
                errors.append(f"PID {pid}: {exc}")
        self.reload_case()
        if errors:
            QMessageBox.warning(self, "Delete", "\n".join(errors))
        self.statusBar().showMessage(f"Deleted {done} file{'s' if done != 1 else ''}; "
                                     f"fingerprints kept in the quarantine log.")

    def delete_quarantined(self):
        pids = sorted({e.pid for e in list_quarantine(self.case.root) if e.pid is not None})
        if not pids:
            QMessageBox.information(self, "Delete", "Nothing in this case is quarantined.")
            return
        self.delete_pids(pids)

    def restore_all(self):
        pids = sorted({e.pid for e in list_quarantine(self.case.root) if e.pid is not None})
        if not pids:
            QMessageBox.information(self, "Restore", "Nothing in this case is quarantined.")
            return
        self.restore_pids(pids)

    def show_quarantine_log(self):
        entries = read_log(self.case.root)
        lines = [f"{e['time']}  {e['action']:<10}  PID {e.get('pid')}  {e.get('process') or ''}"
                 f"  {e['original']}  sha256 {e['sha256'][:16]}…" for e in entries]
        dialog = QDialog(self)
        dialog.setWindowTitle("Quarantine log")
        dialog.resize(900, 420)
        text = QPlainTextEdit(readOnly=True)
        text.setFont(mono_font())
        text.setPlainText("\n".join(lines) or "Nothing has been quarantined in this case.")
        lay = QVBoxLayout(dialog)
        lay.addWidget(plain_label(str(self.case.root / "quarantine" / "log.jsonl")))
        lay.addWidget(text)
        dialog.exec()

    # --- Ghidra ------------------------------------------------------------------------
    def ghidra_dir(self) -> Path | None:
        return find_ghidra(self.settings.value("ghidra_dir") or None)

    def choose_ghidra_dir(self):
        current = self.ghidra_dir()
        path = QFileDialog.getExistingDirectory(
            self, "Ghidra install folder (contains ghidraRun.bat)",
            str(current) if current else "")
        if not path:
            return
        if not is_ghidra_dir(path):
            QMessageBox.warning(self, "Ghidra folder",
                                f"{path}\ndoesn't look like a Ghidra install (no "
                                f"support\\launch.properties).")
            return
        self.settings.setValue("ghidra_dir", path)
        self.view.detail.ghidra_available = True
        self.statusBar().showMessage(f"Using Ghidra at {path}")
        if self.case:
            self.reload_case()

    def yara_dirs(self) -> list[str]:
        folder = self.settings.value("yara_dir") or ""
        return [folder] if folder and Path(folder).exists() else []

    def choose_yara_dir(self):
        path = QFileDialog.getExistingDirectory(
            self, "Folder of YARA rules (.yar / .yara, searched recursively)",
            self.settings.value("yara_dir") or "")
        if not path:
            return
        from memtriage.yarascan import load_rules
        ruleset = load_rules([path], include_bundled=False)
        if ruleset.rules is None:
            QMessageBox.warning(self, "YARA rules", f"No usable rules in {path}." + (
                f"\n\n{len(ruleset.errors)} file(s) failed to compile." if ruleset.errors
                else ""))
            return
        self.settings.setValue("yara_dir", path)
        skipped = (f"\n{len(ruleset.errors)} file(s) failed to compile and will be skipped."
                   if ruleset.errors else "")
        msg = (f"Using {ruleset.count} rule(s) from {len(ruleset.files)} file(s) in\n{path}, "
               f"plus memtriage's starter rules.{skipped}")
        if self.case:
            answer = QMessageBox.question(self, "YARA rules", msg + "\n\nRe-scan this case's "
                                          "extracted files now?")
            if answer == QMessageBox.StandardButton.Yes:
                self.rescan_files()
        else:
            QMessageBox.information(self, "YARA rules", msg)

    def rescan_files(self):
        """Imports, strings and YARA for every extracted file (fast; no Ghidra)."""
        if not self.case:
            return
        root, config, dirs = self.case.root, self.case.config, self.yara_dirs()
        outcome = run_with_progress(
            self, "Re-scan", "Reading imports and strings and running YARA on the "
            "extracted files…",
            lambda cancel: analyze_files(root, None, config=config, yara_dirs=dirs))
        self.reload_case()
        if outcome is not None and outcome.yara is not None:
            hits = sum(len((f.yara or {}).get("matches") or []) for f in self.case.snapshot.files)
            self.statusBar().showMessage(
                f"Scanned {outcome.files} file(s) with {outcome.yara.count} YARA rule(s): "
                f"{hits} match(es).")

    def ghidra_pids(self, pids: list[int]):
        """Run Ghidra on the extracted files of ``pids`` in the background."""
        if not self.case or not pids:
            return
        ghidra = self.ghidra_dir()
        if ghidra is None:
            QMessageBox.information(self, "Ghidra", "Ghidra was not found. Install Ghidra 12 "
                                    "or newer and choose its folder under Tools → Ghidra "
                                    "folder.")
            return
        if not any(self.case.snapshot.files_for(p) for p in pids):
            QMessageBox.information(self, "Ghidra", "There are no extracted files to analyze "
                                    "for these processes yet. Extract their executables "
                                    "first.")
            return
        root, config = self.case.root, self.case.config
        outcome = run_with_progress(
            self, "Ghidra", "Ghidra is analyzing the extracted files. This can take a minute "
            "or more per program…",
            lambda cancel: analyze_files(root, pids, ghidra_dir=ghidra, config=config,
                                         cancel=cancel, yara_dirs=self.yara_dirs()))
        self.reload_case()
        run = outcome.ghidra if outcome else None
        if run is None:
            return
        if not run.ok:
            QMessageBox.warning(self, "Ghidra", run.error or "Ghidra did not finish.")
        else:
            failed = f" ({len(run.failed)} failed)" if run.failed else ""
            self.statusBar().showMessage(f"Ghidra analyzed {run.files} file(s) in "
                                         f"{run.seconds:.0f}s{failed}. See the Code tab.")

    # --- baseline diff -----------------------------------------------------------------
    def choose_baseline(self):
        from memtriage.pipeline import set_baseline

        path, _ = QFileDialog.getOpenFileName(
            self, "Compare with baseline", str(self.settings.value("baseline_dir") or ""),
            "memtriage baseline (*.json)")
        if not path:
            return
        try:
            set_baseline(self.case.root, path)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Baseline", f"Can't use {path}: {exc}")
            return
        self.settings.setValue("baseline_dir", str(Path(path).parent))
        self.reload_case()
        d = self.case.snapshot.baseline_diff
        if d is not None:
            self.view.tabs.setCurrentIndex(self.view.tab_baseline)
            self.statusBar().showMessage(f"Compared with {Path(path).name}: {d.total} "
                                         "new item(s). Scores now include the baseline.")
            if d.os_mismatch:
                QMessageBox.warning(self, "Baseline", d.os_mismatch)

    def clear_baseline(self):
        from memtriage.pipeline import set_baseline
        set_baseline(self.case.root, None)
        self.reload_case()
        self.statusBar().showMessage("No longer comparing with a baseline.")

    def create_baseline(self):
        from memtriage import baseline

        if any(f.score >= 40 for f in self.case.scores.findings) and QMessageBox.question(
                self, "Create baseline", "This case has high or critical findings. A "
                "baseline should come from a machine you know is clean, or its malware "
                "becomes \"normal\". Create it anyway?") != QMessageBox.StandardButton.Yes:
            return
        default = str(Path(str(self.settings.value("baseline_dir") or self.case.root))
                      / f"{self.case.root.name}.baseline.json")
        path, _ = QFileDialog.getSaveFileName(self, "Create baseline", default,
                                              "memtriage baseline (*.json)")
        if not path:
            return
        base = baseline.Baseline()
        base.add_case(self.case)
        base.save(Path(path))
        self.settings.setValue("baseline_dir", str(Path(path).parent))
        self.statusBar().showMessage(f"Baseline saved to {path}: {base.summary()}.")

    def choose_iocs(self):
        """Check the case against indicator lists (STIX bundles or text files), added to
        any it is already checked against."""
        from memtriage.pipeline import set_iocs

        paths, _ = QFileDialog.getOpenFileNames(
            self, "Check against indicator lists", str(self.settings.value("ioc_dir") or ""),
            "Indicator lists (*.json *.txt *.csv *.ioc);;All files (*)")
        if not paths:
            return
        current = (self.case.manifest.get("iocs") or {}).get("paths") or []
        merged = list(dict.fromkeys([*current, *(str(Path(p).resolve()) for p in paths)]))
        try:
            set_iocs(self.case.root, merged)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Indicator lists", f"Can't use that list:\n{exc}")
            return
        self.settings.setValue("ioc_dir", str(Path(paths[0]).parent))
        self.reload_case()
        snap = self.case.snapshot
        matched = len({h.indicator.id for h in snap.ioc_hits})
        procs = sorted({h.pid for h in snap.ioc_hits if h.pid is not None and not h.system})
        text = (f"Checked against {snap.iocs.summary()}: {matched} matched"
                + (f" in {len(procs)} process(es)" if procs else "") + ".")
        self.statusBar().showMessage(text)
        QMessageBox.information(self, "Indicator lists", text + (
            "\n\nMatches are listed in each process's Why tab and the System tab "
            "(ioc_match)." if matched else ""))

    def clear_iocs(self):
        from memtriage.pipeline import set_iocs
        set_iocs(self.case.root, None)
        self.reload_case()
        self.statusBar().showMessage("No longer checking indicator lists.")

    def compare_with_case(self, other: str | Path | None = None):
        """Put the open case (A) side by side with another case folder (B)."""
        from memtriage import compare
        from memtriage.gui.compare_dialog import CompareDialog

        if other is None:
            other = QFileDialog.getExistingDirectory(
                self, "Compare with another case (B)",
                str(self.settings.value("compare_dir") or self.case.root.parent))
            if not other:
                return
        other = Path(other)
        if other.resolve() == self.case.root.resolve():
            QMessageBox.information(self, "Compare", "That is the open case. Choose another "
                                                     "case folder.")
            return
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            comp = compare.compare_cases(self.case.root, other, self.case.config)
        except (OSError, ValueError) as exc:
            QGuiApplication.restoreOverrideCursor()
            QMessageBox.warning(self, "Compare", f"Can't compare with {other}:\n{exc}")
            return
        QGuiApplication.restoreOverrideCursor()
        self.settings.setValue("compare_dir", str(other.parent))
        self.compare_dialog = CompareDialog(comp, self.case.config, self,
                                            open_pid=self.view.select_pid)
        self.compare_dialog.show()
        self.statusBar().showMessage(f"Compared with {other.name}: {comp.summary()}.")

    # --- fingerprint lookups (opt-in) ------------------------------------------------------
    def lookup_keys(self) -> dict[str, str]:
        """Environment variables win; otherwise the keys saved in the app's settings."""
        from memtriage.lookup import keys_from_env
        keys = {}
        for provider in ("virustotal", "malwarebazaar"):
            saved = self.settings.value(f"lookup_key_{provider}") or ""
            if saved:
                keys[provider] = str(saved)
        return {**keys, **keys_from_env()}

    def edit_lookup_keys(self) -> bool:
        from PySide6.QtWidgets import QDialog, QDialogButtonBox, QFormLayout, QLineEdit

        dialog = QDialog(self)
        dialog.setWindowTitle("Fingerprint lookup keys")
        form = QFormLayout(dialog)
        form.addRow(plain_label(
            "Free API keys let memtriage ask whether a threat-intelligence service already "
            "knows an extracted file. Only fingerprints (SHA-256 and import hash) are sent, "
            "never the files, and only when you ask.\n\n"
            "VirusTotal: sign up at virustotal.com, then your profile → API key.\n"
            "MalwareBazaar: sign in at auth.abuse.ch, then Optional → Auth-Key.\n\n"
            "Keys are saved in your Windows user settings. The VT_API_KEY and "
            "MALWAREBAZAAR_API_KEY environment variables take precedence."))
        fields = {}
        for provider, label in (("virustotal", "VirusTotal API key"),
                                ("malwarebazaar", "MalwareBazaar Auth-Key")):
            edit = QLineEdit(str(self.settings.value(f"lookup_key_{provider}") or ""))
            edit.setEchoMode(QLineEdit.EchoMode.Password)
            edit.setClearButtonEnabled(True)
            fields[provider] = edit
            form.addRow(label, edit)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save
                                   | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return False
        for provider, edit in fields.items():
            value = edit.text().strip()
            if value:
                self.settings.setValue(f"lookup_key_{provider}", value)
            else:
                self.settings.remove(f"lookup_key_{provider}")
        return True

    def lookup_pids(self, pids: list[int], confirm: bool = True):
        """Send the fingerprints of ``pids``' extracted files to the lookup services."""
        if not self.case or not pids:
            return
        files = [f for p in pids for f in self.case.snapshot.files_for(p)]
        if not files:
            QMessageBox.information(self, "Fingerprint lookup", "There are no analyzed "
                                    "extracted files for these processes yet. Extract their "
                                    "executables first.")
            return
        keys = self.lookup_keys()
        if not keys:
            if not self.edit_lookup_keys():
                return
            keys = self.lookup_keys()
            if not keys:
                return
        names = {"virustotal": "VirusTotal", "malwarebazaar": "MalwareBazaar"}
        hashes = {f.sha256 for f in files}
        imphashes = {f.imphash for f in files if f.imphash} if "malwarebazaar" in keys else set()
        what = f"{len(hashes)} SHA-256 fingerprint(s)" + (
            f" and {len(imphashes)} import hash(es)" if imphashes else "")
        slow = (" VirusTotal's free tier allows 4 lookups a minute, so this takes about "
                f"{(len(hashes) - 1) * 15 // 60 + 1} minute(s)."
                if "virustotal" in keys and len(hashes) > 4 else "")
        if confirm and QMessageBox.question(
                self, "Fingerprint lookup",
                f"Send {what} from {len(files)} extracted file(s) to "
                f"{' and '.join(names[k] for k in sorted(keys))}?\n\n"
                f"No file contents are sent. The services will see the hashes and your IP "
                f"address.{slow}") != QMessageBox.StandardButton.Yes:
            return
        from memtriage.pipeline import lookup_files

        root = self.case.root
        run = run_with_progress(
            self, "Fingerprint lookup", f"Looking up {what}…",
            lambda cancel: lookup_files(root, keys, pids, cancel=cancel))
        self.reload_case()
        if run is None:
            return
        if run.stopped:
            QMessageBox.warning(self, "Fingerprint lookup", "\n".join(
                f"{names.get(k, k)}: {v}" for k, v in run.stopped.items()))
        known = sum(1 for p in pids for f in self.case.snapshot.files_for(p)
                    if any(((f.lookups or {}).get(k) or {}).get("found")
                           for k in ("virustotal", "malwarebazaar", "malwarebazaar_imphash")))
        errs = f", {len(run.errors)} error(s)" if run.errors else ""
        self.statusBar().showMessage(f"Sent {run.queried} lookup(s): {known} of {len(files)} "
                                     f"file(s) known to a service{errs}. See Code → "
                                     f"Reputation.")

    def close_case(self):
        self.case = None
        self.stack.setCurrentWidget(self.start)
        self._update_actions()
        self._update_title()
        self.statusBar().clearMessage()
        self.case_info.setText("")

    # --- misc actions ------------------------------------------------------------------
    def export_report(self):
        default = str(self.case.root / "report.html")
        path, chosen = QFileDialog.getSaveFileName(
            self, "Export case report", default,
            "HTML report (*.html);;PDF report (*.pdf)")
        if not path:
            return
        out = Path(path)
        if "PDF" in (chosen or "") and out.suffix.lower() != ".pdf":
            out = out.with_suffix(".pdf")
        from memtriage.report import build_report
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            html_text = build_report(self.case)
            if out.suffix.lower() == ".pdf":
                from memtriage.report_pdf import html_to_pdf
                html_to_pdf(html_text, out)
            else:
                out.write_text(html_text, encoding="utf-8")
        except OSError as exc:
            QGuiApplication.restoreOverrideCursor()
            QMessageBox.critical(self, "Export report", f"Could not write {out}:\n{exc}")
            return
        QGuiApplication.restoreOverrideCursor()
        self.statusBar().showMessage(f"Report written to {out}")
        answer = QMessageBox.question(self, "Report exported",
                                      f"Report written to:\n{out}\n\nOpen it now?")
        if answer == QMessageBox.StandardButton.Yes:
            self._open_path(out)

    def export_timeline(self):
        from memtriage.timeline import export_timeline
        default = str(self.case.root / "timeline.jsonl")
        path, chosen = QFileDialog.getSaveFileName(
            self, "Export timeline", default,
            "Timesketch JSONL (*.jsonl);;Plaso l2tcsv (*.csv)")
        if not path:
            return
        out = Path(path)
        fmt = "l2tcsv" if ("l2tcsv" in (chosen or "") or out.suffix.lower() == ".csv") \
            else "jsonl"
        merge = []
        answer = QMessageBox.question(
            self, "Merge a Plaso timeline?",
            "Also merge a disk timeline from Plaso (psort -o json_line) or another "
            "Timesketch JSONL file, so disk and memory events are in one timeline?")
        if answer == QMessageBox.StandardButton.Yes:
            plaso, _ = QFileDialog.getOpenFileName(
                self, "Plaso json_line or Timesketch JSONL timeline", "",
                "JSON lines (*.jsonl *.json *.txt);;All files (*)")
            if plaso:
                merge = [Path(plaso)]
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            ours, total = export_timeline(self.case, out, fmt=fmt, merge=merge)
        except (OSError, ValueError) as exc:
            QGuiApplication.restoreOverrideCursor()
            QMessageBox.critical(self, "Export timeline", f"Could not write {out}:\n{exc}")
            return
        QGuiApplication.restoreOverrideCursor()
        merged = f" (+{total - ours} from Plaso)" if total != ours else ""
        self.statusBar().showMessage(f"Wrote {total} events to {out}{merged}")

    def _open_path(self, path: Path):
        if sys.platform == "win32":
            os.startfile(str(path))
        else:
            subprocess.Popen(["xdg-open" if sys.platform != "darwin" else "open", str(path)])

    def export_csv(self):
        default = str(self.case.root / "findings.csv")
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", default, "CSV (*.csv)")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["score", "severity", "process", "pid", "ppid", "rule", "weight",
                             "reason", "attack"])
            for f in self.case.scores.findings:
                p, sev = f.process, severity(f.score, self.case.config)
                for s in f.signals or [None]:
                    writer.writerow([safe_cell(v) for v in (
                        f.score, sev, p.name, p.pid, p.ppid, s.id if s else "",
                        s.weight if s else "", s.reason if s else "",
                        " ".join(s.attack) if s else "")])
        self.statusBar().showMessage(f"Exported {path}")

    def export_attack_layer(self):
        from memtriage.attack import write_layer

        default = str(self.case.root / "attack_layer.json")
        path, _ = QFileDialog.getSaveFileName(self, "Export ATT&CK Navigator layer", default,
                                              "ATT&CK Navigator layer (*.json)")
        if not path:
            return
        image = Path(self.case.manifest.get("image", {}).get("path", "")).name or \
            self.case.root.name
        write_layer(self.case.scores, Path(path), f"memtriage: {image}",
                    f"Techniques suggested by memtriage's evidence in {image}.")
        self.statusBar().showMessage(f"Exported {path}. Open it in the ATT&CK Navigator "
                                     "(Open Existing Layer → Upload from local).")

    def export_stix(self):
        from PySide6.QtWidgets import QInputDialog

        from memtriage import stix

        levels = ["TLP:AMBER (your organization and its clients)",
                  "TLP:GREEN (your community)", "TLP:CLEAR (anyone)",
                  "TLP:RED (named recipients only)"]
        choice, ok = QInputDialog.getItem(
            self, "Export STIX indicators", "Indicators of critical and high processes, "
            "the malware families and ATT&CK techniques, as a STIX 2.1 bundle for MISP, "
            "OpenCTI or a SIEM.\n\nWho may see it (Traffic Light Protocol)?", levels, 0,
            False)
        if not ok:
            return
        tlp = choice.split()[0].split(":")[1].lower()
        default = str(self.case.root / "indicators.stix.json")
        path, _ = QFileDialog.getSaveFileName(self, "Export STIX indicators", default,
                                              "STIX 2.1 bundle (*.json)")
        if not path:
            return
        _, bundle = stix.write_bundle(self.case, Path(path), tlp=tlp)
        counts = stix.summary(bundle)
        self.statusBar().showMessage(
            f"Exported {counts.get('indicator', 0)} indicator(s) to {path} "
            f"(TLP:{tlp.upper()}).")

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
