"""Running an analysis from the app: the setup dialog, a background worker, and the
progress dialog with per-plugin status and Cancel."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from memtriage.case import Case
from memtriage.gui.theme import SEVERITY_COLORS
from memtriage.pipeline import AnalysisOutcome, run_analysis
from memtriage.scoring import load_config
from memtriage.volrunner import DEFAULT_PLUGINS, PluginResult, PluginSpec

IMAGE_FILTER = ("Memory images (*.raw *.mem *.vmem *.dmp *.lime *.bin *.img *.mddramimage);;"
                "All files (*)")
PLUGIN_HELP = {
    "info": "OS and kernel details",
    "pslist": "active process list",
    "psscan": "processes found by scanning memory (finds hidden ones)",
    "pstree": "parent/child tree, image paths",
    "cmdline": "process command lines",
    "netscan": "network connections",
    "ldrmodules": "DLLs hidden from the loader",
    "malfind": "injected code (dumps each region)",
    "hollowprocesses": "process hollowing",
    "pebmasquerade": "processes faking their name or path",
    "processghosting": "processes whose file was deleted",
}


@dataclass
class AnalysisRequest:
    image: Path
    case_root: Path
    plugins: list[PluginSpec]
    vol: str | None = None
    timeout_s: float | None = None
    config_path: Path | None = None
    overwrite: bool = False
    config: dict = field(default_factory=dict)
    extract_level: str | None = "high"
    ghidra_dir: Path | None = None
    yara_dirs: list = field(default_factory=list)


def _browse_row(edit: QLineEdit, button_text: str = "Browse…") -> tuple[QWidget, QPushButton]:
    row = QWidget()
    lay = QHBoxLayout(row)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.addWidget(edit, 1)
    btn = QPushButton(button_text)
    lay.addWidget(btn)
    return row, btn


class AnalyzeDialog(QDialog):
    """Pick an image, a case folder and options. ``request()`` returns the result."""

    def __init__(self, parent=None, image: Path | None = None, ghidra_dir: Path | None = None):
        super().__init__(parent)
        self.setWindowTitle("Analyze a memory image")
        self._ghidra_dir = ghidra_dir
        self.setMinimumWidth(620)
        self._case_edited = False

        self.image_edit = QLineEdit()
        self.image_edit.setPlaceholderText("e.g. C:\\cases\\workstation.raw")
        self.case_edit = QLineEdit()
        self.case_edit.setPlaceholderText("Folder to save the results in")
        image_row, image_btn = _browse_row(self.image_edit)
        case_row, case_btn = _browse_row(self.case_edit)
        image_btn.clicked.connect(self._pick_image)
        case_btn.clicked.connect(self._pick_case)
        self.image_edit.textChanged.connect(self._image_changed)
        self.case_edit.textEdited.connect(lambda _: setattr(self, "_case_edited", True))

        form = QFormLayout()
        form.addRow("Memory image", image_row)
        form.addRow("Save case to", case_row)

        self.plugin_list = QListWidget()
        for spec in DEFAULT_PLUGINS:
            item = QListWidgetItem(f"{spec.name}  —  {PLUGIN_HELP.get(spec.key, '')}")
            item.setCheckState(Qt.CheckState.Checked)
            item.setData(Qt.ItemDataRole.UserRole, spec)
            self.plugin_list.addItem(item)
        self.plugin_list.setMaximumHeight(220)
        plugins_box = QGroupBox("Volatility plugins")
        QVBoxLayout(plugins_box).addWidget(self.plugin_list)

        self.vol_edit = QLineEdit()
        self.vol_edit.setPlaceholderText("Auto-detect (the vol installed with memtriage)")
        vol_row, vol_btn = _browse_row(self.vol_edit)
        vol_btn.clicked.connect(self._pick_vol)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(0, 24 * 60)
        self.timeout_spin.setSuffix(" min")
        self.timeout_spin.setSpecialValueText("No limit")
        self.extract_check = QCheckBox(
            "After scoring, extract the executables of critical and high processes")
        self.extract_check.setChecked(True)
        self.extract_check.setToolTip(
            "Saves the suspicious programs themselves into the case folder as evidence. "
            "They may be working malware; you are offered quarantine afterwards.")
        self.config_edit = QLineEdit()
        self.config_edit.setPlaceholderText("Built-in defaults")
        config_row, config_btn = _browse_row(self.config_edit)
        config_btn.clicked.connect(self._pick_config)
        adv = QGroupBox("Advanced")
        adv_form = QFormLayout(adv)
        adv_form.addRow("Volatility", vol_row)
        adv_form.addRow("Time limit per plugin", self.timeout_spin)
        adv_form.addRow("Scoring config", config_row)

        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.start_btn = self.buttons.addButton("Analyze", QDialogButtonBox.ButtonRole.AcceptRole)
        self.start_btn.setDefault(True)
        self.buttons.accepted.connect(self._accept)
        self.buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(plugins_box)
        layout.addWidget(self.extract_check)
        self.ghidra_check = QCheckBox("Then analyze the extracted files with Ghidra "
                                      "(decompiles notable code; slower)")
        if ghidra_dir is None:
            self.ghidra_check.setEnabled(False)
            self.ghidra_check.setToolTip("Ghidra was not found: set its folder under "
                                         "Tools → Ghidra folder.")
        else:
            self.ghidra_check.setToolTip(f"Ghidra: {ghidra_dir}")
        layout.addWidget(self.ghidra_check)
        layout.addWidget(adv)
        layout.addWidget(self.buttons)

        self._request: AnalysisRequest | None = None
        if image:
            self.image_edit.setText(str(image))
        self._update_enabled()

    # --- pickers -----------------------------------------------------------------------
    def _pick_image(self):
        path, _ = QFileDialog.getOpenFileName(self, "Memory image", "", IMAGE_FILTER)
        if path:
            self.image_edit.setText(path)

    def _pick_case(self):
        path = QFileDialog.getExistingDirectory(self, "Save case to")
        if path:
            self.case_edit.setText(path)
            self._case_edited = True

    def _pick_vol(self):
        path, _ = QFileDialog.getOpenFileName(self, "Volatility 3", "",
                                              "vol (vol.exe vol.py);;All files (*)")
        if path:
            self.vol_edit.setText(path)

    def _pick_config(self):
        path, _ = QFileDialog.getOpenFileName(self, "Scoring config", "",
                                              "YAML (*.yaml *.yml);;All files (*)")
        if path:
            self.config_edit.setText(path)

    def _image_changed(self, text: str):
        if text and not self._case_edited:
            image = Path(text)
            self.case_edit.setText(str(image.with_name(f"{image.stem}_memtriage")))
        self._update_enabled()

    def _update_enabled(self):
        self.start_btn.setEnabled(bool(self.image_edit.text().strip()))

    # --- accept ------------------------------------------------------------------------
    def _accept(self):
        image = Path(self.image_edit.text().strip())
        case_text = self.case_edit.text().strip()
        case_root = Path(case_text) if case_text else image.with_name(f"{image.stem}_memtriage")
        items = [self.plugin_list.item(i) for i in range(self.plugin_list.count())]
        plugins = [it.data(Qt.ItemDataRole.UserRole) for it in items
                   if it.checkState() == Qt.CheckState.Checked]
        if not image.is_file():
            QMessageBox.warning(self, "memtriage", f"No file at:\n{image}")
            return
        if not plugins:
            QMessageBox.warning(self, "memtriage", "Pick at least one plugin.")
            return
        config_text = self.config_edit.text().strip()
        config_path = Path(config_text) if config_text else None
        try:
            config = load_config(config_path)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Scoring config", str(exc))
            return
        overwrite = False
        if Case(case_root).exists():
            answer = QMessageBox.question(
                self, "Replace case?",
                f"{case_root}\nalready holds a memtriage case. Replace it?")
            if answer != QMessageBox.StandardButton.Yes:
                return
            overwrite = True
        minutes = self.timeout_spin.value()
        self._request = AnalysisRequest(
            image=image, case_root=case_root, plugins=plugins,
            vol=self.vol_edit.text().strip() or None,
            timeout_s=minutes * 60 if minutes else None,
            config_path=config_path, overwrite=overwrite, config=config,
            extract_level="high" if self.extract_check.isChecked() else None,
            ghidra_dir=self._ghidra_dir if self.ghidra_check.isChecked() else None)
        self.accept()

    def request(self) -> AnalysisRequest | None:
        return self._request


class AnalysisWorker(QObject):
    plugin_started = Signal(int, int, str)
    plugin_done = Signal(int, int, object)
    extract_started = Signal(object)        # list of PIDs
    extract_done = Signal(object, object)   # PIDs, PluginResult or None
    ghidra_progress = Signal(int, int, str)
    finished = Signal(object)   # AnalysisOutcome
    failed = Signal(str)

    def __init__(self, request: AnalysisRequest):
        super().__init__()
        self.request = request
        self.cancel_event = threading.Event()

    @Slot()
    def run(self):
        r = self.request
        try:
            outcome = run_analysis(
                r.image, r.case_root, r.plugins, vol=r.vol, config=r.config,
                timeout_s=r.timeout_s, overwrite=r.overwrite, cancel=self.cancel_event,
                on_plugin_start=lambda i, n, spec: self.plugin_started.emit(i, n, spec.name),
                on_plugin_done=lambda i, n, res: self.plugin_done.emit(i, n, res),
                extract_level=r.extract_level,
                on_extract_start=lambda pids: self.extract_started.emit(pids),
                on_extract=lambda pids, res: self.extract_done.emit(pids, res),
                ghidra_dir=r.ghidra_dir, yara_dirs=r.yara_dirs,
                on_ghidra_progress=lambda i, n, f: self.ghidra_progress.emit(i, n, f))
        except Exception as exc:  # noqa: BLE001 (report it; the thread must not die silently)
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.finished.emit(outcome)


class _FunctionWorker(QObject):
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn
        self.cancel_event = threading.Event()

    @Slot()
    def run(self):
        try:
            result = self.fn(self.cancel_event)
        except Exception as exc:  # noqa: BLE001 (report it; the thread must not die silently)
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.finished.emit(result)


def run_with_progress(parent, title: str, text: str, fn):
    """Run ``fn(cancel_event)`` on a background thread behind a busy dialog with Cancel.
    Returns its result, or None if it was cancelled or raised (errors are shown)."""
    from PySide6.QtCore import QEventLoop
    from PySide6.QtWidgets import QProgressDialog

    dialog = QProgressDialog(text, "Cancel", 0, 0, parent)
    dialog.setWindowTitle(title)
    dialog.setMinimumDuration(0)
    dialog.setAutoClose(False)
    thread = QThread(parent)
    worker = _FunctionWorker(fn)
    worker.moveToThread(thread)
    loop = QEventLoop()
    outcome = {}
    worker.finished.connect(lambda r: (outcome.setdefault("result", r), loop.quit()))
    worker.failed.connect(lambda m: (outcome.setdefault("error", m), loop.quit()))
    dialog.canceled.connect(worker.cancel_event.set)
    thread.started.connect(worker.run)
    thread.start()
    dialog.show()
    loop.exec()
    thread.quit()
    thread.wait(5000)
    cancelled = worker.cancel_event.is_set()
    dialog.canceled.disconnect()  # closing a QProgressDialog emits canceled
    dialog.close()
    if "error" in outcome:
        QMessageBox.critical(parent, title, outcome["error"])
        return None
    return None if cancelled else outcome.get("result")


class ProgressDialog(QDialog):
    """Runs an AnalysisRequest on a background thread and shows each plugin's status.
    After ``exec()``, ``outcome`` holds the result (or ``error`` the failure)."""

    def __init__(self, request: AnalysisRequest, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Analyzing {request.image.name}")
        self.setMinimumWidth(620)
        self.outcome: AnalysisOutcome | None = None
        self.error: str | None = None
        self._start = time.monotonic()

        self.status = QLabel("Starting Volatility…")
        self.bar = QProgressBar()
        self._extract = request.extract_level is not None
        self.bar.setRange(0, len(request.plugins) + (1 if self._extract else 0))
        self.list = QListWidget()
        for spec in request.plugins:
            self.list.addItem(f"○  {spec.name}")
        if self._extract:
            self.list.addItem("○  Extract executables of critical/high processes")
        self._ghidra = request.ghidra_dir is not None
        if self._ghidra:
            self.list.addItem("○  Ghidra: analyze extracted files")
            self.bar.setMaximum(self.bar.maximum() + 1)
        self.elapsed = QLabel()
        self.keep_open = QCheckBox("Keep this window open when finished")
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self._cancel)

        bottom = QHBoxLayout()
        bottom.addWidget(self.elapsed)
        bottom.addStretch(1)
        bottom.addWidget(self.keep_open)
        bottom.addWidget(self.cancel_btn)
        layout = QVBoxLayout(self)
        layout.addWidget(self.status)
        layout.addWidget(self.bar)
        layout.addWidget(self.list, 1)
        layout.addLayout(bottom)

        self._timer = QTimer(self, interval=500, timeout=self._tick)
        self._timer.start()
        self._tick()

        self.thread_ = QThread(self)
        self.worker = AnalysisWorker(request)
        self.worker.moveToThread(self.thread_)
        self.thread_.started.connect(self.worker.run)
        self.worker.plugin_started.connect(self._started)
        self.worker.plugin_done.connect(self._done)
        self.worker.extract_started.connect(self._extract_started)
        self.worker.extract_done.connect(self._extract_done)
        self.worker.ghidra_progress.connect(self._ghidra_progress)
        self.worker.finished.connect(self._finished)
        self.worker.failed.connect(self._failed)
        self.thread_.start()

    def _tick(self):
        secs = int(time.monotonic() - self._start)
        self.elapsed.setText(f"Elapsed {secs // 60}:{secs % 60:02d}")

    def _started(self, i: int, n: int, name: str):
        self.status.setText(f"Running {name} ({i + 1} of {n})…")
        self.list.item(i).setText(f"▶  {name}  —  running…")
        self.list.scrollToItem(self.list.item(i))

    def _done(self, i: int, n: int, result: PluginResult):
        item = self.list.item(i)
        if result.ok:
            item.setText(f"✓  {result.name}  —  {result.rows} rows in {result.duration_s:.1f}s")
        else:
            item.setText(f"✗  {result.name}  —  {result.error}")
            item.setForeground(QColor(SEVERITY_COLORS["critical"]))
        self.bar.setValue(i + 1)

    def _extract_started(self, pids):
        item = self.list.item(self.list.count() - (2 if self._ghidra else 1))
        item.setText(f"▶  Extracting executables of {len(pids)} process"
                     f"{'es' if len(pids) != 1 else ''}…")
        self.status.setText("Extracting the executables of critical/high processes…")
        self.list.scrollToItem(item)

    def _ghidra_progress(self, i: int, n: int, file: str):
        item = self.list.item(self.list.count() - 1)
        item.setText(f"▶  Ghidra [{i + 1}/{n}]: {file.rsplit('/', 1)[-1]}")
        self.status.setText("Ghidra is analyzing the extracted files (this can take a few "
                            "minutes)…")
        self.list.scrollToItem(item)

    def _extract_done(self, pids, result):
        item = self.list.item(self.list.count() - (2 if self._ghidra else 1))
        if result is None:
            item.setText("–  Extract executables: no critical/high processes")
        elif result.ok:
            item.setText(f"✓  Extracted executables ({result.rows} of {len(pids)} processes "
                         f"reachable) in {result.duration_s:.1f}s")
        else:
            item.setText(f"✗  Extract executables  —  {result.error}")
            item.setForeground(QColor(SEVERITY_COLORS["critical"]))
        self.bar.setValue(self.bar.maximum())

    def _stop_thread(self):
        self._timer.stop()
        self.thread_.quit()
        self.thread_.wait(5000)

    def _finished(self, outcome: AnalysisOutcome):
        self.outcome = outcome
        run = outcome.file_analysis.ghidra if outcome.file_analysis else None
        if self._ghidra:
            item = self.list.item(self.list.count() - 1)
            if run is None:
                item.setText("–  Ghidra: nothing was extracted to analyze")
            elif run.ok:
                failed = f", {len(run.failed)} failed" if run.failed else ""
                item.setText(f"✓  Ghidra analyzed {run.files} file(s) in {run.seconds:.0f}s"
                             f"{failed}")
            else:
                item.setText(f"✗  Ghidra  —  {(run.error or '').splitlines()[0][:120]}")
                item.setForeground(QColor(SEVERITY_COLORS["critical"]))
            self.bar.setValue(self.bar.maximum())
        self._stop_thread()
        if outcome.cancelled:
            self.status.setText("Cancelled. Plugins that finished are saved in the case folder.")
        else:
            n = len(outcome.results)
            self.status.setText(f"Done: {n - outcome.failures} of {n} plugins succeeded.")
        self.cancel_btn.setText("Close")
        self.cancel_btn.clicked.disconnect()
        self.cancel_btn.clicked.connect(self.accept)
        if not self.keep_open.isChecked() and not outcome.cancelled:
            self.accept()

    def _failed(self, message: str):
        self.error = message
        self._stop_thread()
        self.status.setText("The analysis stopped with an error.")
        QMessageBox.critical(self, "Analysis failed", message)
        self.reject()

    def _cancel(self):
        self.worker.cancel_event.set()
        self.cancel_btn.setEnabled(False)
        self.status.setText("Cancelling… (stopping the current plugin)")

    def closeEvent(self, event):
        if self.thread_.isRunning():
            self._cancel()
            event.ignore()  # closes once the worker reports back
        else:
            super().closeEvent(event)
