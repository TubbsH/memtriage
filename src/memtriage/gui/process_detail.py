"""The right-hand panel: everything about one process.

Text that came out of the memory image is attacker-controlled. It goes into plain-text
widgets, and the one rich-text label (the clickable parent chain) escapes every value.
"""

from __future__ import annotations

import html
import json

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from memtriage.dumps import hex_lines, region_bytes
from memtriage.gui.code_panel import CodePanel
from memtriage.gui.theme import badge_style, mono_font, plain_label, severity_color
from memtriage.models import Process, ProcessFinding
from memtriage.pipeline import LoadedCase
from memtriage.quarantine import deleted_files, dumped_regions, is_quarantined
from memtriage.scoring import hidden_module_kind, severity


def _table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    return t


def _fill(table: QTableWidget, rows: list[list[str]], mono_cols: tuple[int, ...] = ()) -> None:
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            item = QTableWidgetItem(value)
            if c in mono_cols:
                item.setFont(mono_font())
            table.setItem(r, c, item)


def _yn(flag) -> str:
    return "yes" if flag else "no" if flag is False else "—"


class ProcessDetail(QWidget):
    navigate = Signal(int)  # user clicked another process (parent / child)
    quarantine_requested = Signal(int)  # pid
    restore_requested = Signal(int)
    extract_requested = Signal(int)
    ghidra_requested = Signal(int)
    lookup_requested = Signal(int)
    delete_requested = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.case: LoadedCase | None = None
        self._pid: int | None = None
        self.ghidra_available = False  # set by the main window

        # header
        self.title = plain_label(wrap=False)
        font = self.title.font()
        font.setPointSize(font.pointSize() + 6)
        font.setBold(True)
        self.title.setFont(font)
        self.score_label = QLabel()
        sfont = self.score_label.font()
        sfont.setPointSize(sfont.pointSize() + 10)
        sfont.setBold(True)
        self.score_label.setFont(sfont)
        self.badge = QLabel()
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lineage = QLabel()
        self.lineage.setTextFormat(Qt.TextFormat.RichText)  # every value html.escape()d
        self.lineage.setWordWrap(True)
        self.lineage.linkActivated.connect(lambda href: self.navigate.emit(int(href)))
        head = QHBoxLayout()
        titles = QVBoxLayout()
        titles.addWidget(self.title)
        titles.addWidget(self.lineage)
        head.addLayout(titles, 1)
        head.addWidget(self.score_label, 0, Qt.AlignmentFlag.AlignTop)
        head.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignTop)

        # quarantine bar: status of this process's extracted memory, and the actions
        self.q_status = plain_label(selectable=False)
        self.q_button = QPushButton("Quarantine extracted memory…")
        self.q_button.setToolTip(
            "Defang the files memtriage extracted from this process (its executable and "
            "injected memory, in the case "
            "folder) so they can't run and antivirus won't delete them. Reversible.\n"
            "This does not touch the machine the memory image came from.")
        self.q_button.clicked.connect(lambda: self.quarantine_requested.emit(self._pid))
        self.r_button = QPushButton("Restore…")
        self.r_button.setToolTip("Turn the quarantined files back into the originals.")
        self.x_button = QPushButton("Extract executable")
        self.x_button.setToolTip(
            "Extract this process's executable from the memory image into the case folder, "
            "to analyze it or keep it as evidence. It may be working malware: you will be "
            "offered quarantine afterwards.")
        self.x_button.clicked.connect(lambda: self.extract_requested.emit(self._pid))
        self.r_button.clicked.connect(lambda: self.restore_requested.emit(self._pid))
        qbar = QHBoxLayout()
        self.d_button = QPushButton("Delete…")
        self.d_button.setToolTip(
            "Permanently delete this process's extracted files (raw or quarantined). Their "
            "fingerprints and analysis stay in the case.")
        self.d_button.clicked.connect(lambda: self.delete_requested.emit(self._pid))
        qbar.addWidget(self.q_status, 1)
        qbar.addWidget(self.x_button)
        qbar.addWidget(self.q_button)
        qbar.addWidget(self.r_button)
        qbar.addWidget(self.d_button)

        # "Why" tab: signals + evidence of the selected one
        self.signals = QTreeWidget()
        self.signals.setHeaderLabels(["Weight", "Reason", "Rule", "ATT&CK"])
        self.signals.setRootIsDecorated(False)
        self.signals.setWordWrap(True)
        self.signals.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.signals.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.signals.header().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.signals.header().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.signals.header().setStretchLastSection(False)
        self.evidence = QPlainTextEdit(readOnly=True)
        self.evidence.setFont(mono_font())
        self.evidence.setPlaceholderText("Select a signal to see its evidence.")
        self.signals.currentItemChanged.connect(self._show_evidence)
        why = QSplitter(Qt.Orientation.Vertical)
        why.addWidget(self.signals)
        why.addWidget(self.evidence)
        why.setSizes([300, 160])

        # "Details" tab
        self.facts = {}
        details = QWidget()
        form = QFormLayout(details)
        for key, label in [("cmdline", "Command line"), ("path", "Path (PEB)"),
                           ("audit_path", "Path (kernel)"), ("parent", "Parent"),
                           ("create_time", "Created"), ("exit_time", "Exited"),
                           ("session_id", "Session"), ("wow64", "32-bit (WoW64)"),
                           ("threads", "Threads"), ("sources", "Seen by")]:
            if key in ("cmdline", "path", "audit_path"):
                # Paths and command lines can be hundreds of characters with no spaces to
                # wrap at; a label would force the whole panel that wide. A read-only field
                # scrolls instead and copies cleanly.
                field = QLineEdit(readOnly=True)
                field.setFrame(False)
                field.setFont(mono_font())
                field.setStyleSheet("QLineEdit { background: transparent; }")
                self.facts[key] = field
            else:
                self.facts[key] = plain_label()
            form.addRow(label, self.facts[key])

        # "Memory" tab
        self.regions = QListWidget()
        self.regions.currentRowChanged.connect(self._show_region)
        self.hex = QPlainTextEdit(readOnly=True)
        self.hex.setFont(mono_font())
        self.hex.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.hex_note = plain_label()
        memory = QWidget()
        mem_lay = QVBoxLayout(memory)
        mem_split = QSplitter(Qt.Orientation.Vertical)
        mem_split.addWidget(self.regions)
        mem_split.addWidget(self.hex)
        mem_split.setSizes([90, 360])
        mem_lay.addWidget(mem_split, 1)
        mem_lay.addWidget(self.hex_note)

        self.modules = _table(["How", "Base", "InLoad", "InInit", "InMem", "Mapped path"])
        self.network = _table(["Proto", "Local", "Remote", "State", "Created"])
        self.children = QListWidget()
        self.children.itemActivated.connect(
            lambda it: self.navigate.emit(it.data(Qt.ItemDataRole.UserRole)))

        self.tabs = QTabWidget()
        self.tab_why = self.tabs.addTab(why, "Why")
        self.tab_details = self.tabs.addTab(details, "Details")
        self.tab_memory = self.tabs.addTab(memory, "Memory")
        self.tab_modules = self.tabs.addTab(self.modules, "Hidden DLLs")
        self.tab_network = self.tabs.addTab(self.network, "Network")
        self.tab_children = self.tabs.addTab(self.children, "Children")
        self.code = CodePanel()
        self.code.ghidra_requested.connect(lambda: self.ghidra_requested.emit(self._pid))
        self.code.lookup_requested.connect(lambda: self.lookup_requested.emit(self._pid))
        self.tab_code = self.tabs.addTab(self.code, "Code")

        self.empty = plain_label("Select a process to see why it was flagged.")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout = QVBoxLayout(self)
        layout.addWidget(self.empty)
        self.body = QWidget()
        body = QVBoxLayout(self.body)
        body.setContentsMargins(0, 0, 0, 0)
        body.addLayout(head)
        body.addLayout(qbar)
        body.addWidget(self.tabs, 1)
        layout.addWidget(self.body)
        self.body.hide()
        self._regions_data: list[dict] = []

    # --- population --------------------------------------------------------------------
    def clear(self):
        self.body.hide()
        self.empty.show()

    def show_process(self, case: LoadedCase, finding: ProcessFinding):
        self.case = case
        p = finding.process
        snap = case.snapshot
        sev = severity(finding.score, case.config)
        self.empty.hide()
        self.body.show()

        self._pid = p.pid
        self.title.setText(f"{p.name or '?'}   PID {p.pid}")
        self._update_quarantine(case, p.pid)
        self.score_label.setText(str(finding.score))
        self.score_label.setStyleSheet(f"color: {severity_color(sev).name()};")
        self.badge.setText(sev.upper() if sev != "none" else "CLEAN")
        self.badge.setStyleSheet(badge_style(sev))
        self.lineage.setText(self._lineage_html(case, p))

        # Why
        self.signals.clear()
        for s in finding.signals:
            weight = f"+{s.weight}"
            if s.evidence.get("multiplier"):
                weight += f"  ({s.evidence['base_weight']}×{s.evidence['multiplier']:g})"
            item = QTreeWidgetItem([weight, s.reason, s.id, ", ".join(s.attack)])
            item.setData(0, Qt.ItemDataRole.UserRole, s.evidence)
            item.setToolTip(1, s.reason)
            if s.attack:
                from memtriage.attack import name as technique_name
                item.setToolTip(3, "\n".join(f"{t}: {technique_name(t)}" for t in s.attack))
            item.setFont(0, mono_font())
            self.signals.addTopLevelItem(item)
        self.evidence.clear()
        if finding.signals:
            self.signals.setCurrentItem(self.signals.topLevelItem(0))
        self.tabs.setTabText(self.tab_why, f"Why ({len(finding.signals)})")

        # Details
        parent = snap.processes.get(p.ppid) if p.ppid is not None else None
        values = {
            "cmdline": p.cmdline or "—",
            "path": p.path or "—",
            "audit_path": p.audit_path or "—",
            "parent": (f"{parent.name} ({parent.pid})" if parent
                       else f"{p.ppid} (not in image)" if p.ppid is not None else "—"),
            "create_time": p.create_time or "—",
            "exit_time": p.exit_time or "still running",
            "session_id": "—" if p.session_id is None else str(p.session_id),
            "wow64": _yn(p.wow64),
            "threads": "—" if p.threads is None else str(p.threads),
            "sources": ", ".join(sorted(p.sources)),
        }
        for key, value in values.items():
            self.facts[key].setText(value)
            if isinstance(self.facts[key], QLineEdit):
                self.facts[key].setCursorPosition(0)  # show the start, not the tail

        # Memory
        exes = [{"start": e.base or 0, "end": (e.base or 0) + self._file_size(case, e) - 1,
                 "protection": "process executable", "notes": None, "hexdump": None,
                 "dump_file": e.dump_file} for e in snap.executables_for(p.pid)]
        self._regions_data = exes + [r.__dict__ for r in snap.regions_for(p.pid)]
        self.regions.clear()
        for r in self._regions_data:
            size_kib = (r["end"] - r["start"] + 1) / 1024
            note = f"  {r['notes']}" if r["notes"] else ""
            q = "   [quarantined]" if is_quarantined(case.root, r["dump_file"]) else ""
            self.regions.addItem(f"{r['start']:#x} – {r['end']:#x}   {r['protection']}   "
                                 f"{size_kib:.1f} KiB{note}{q}")
        self.hex.clear()
        self.hex_note.setText("")
        if self._regions_data:
            self.regions.setCurrentRow(0)
        self._set_tab(self.tab_memory, "Memory", len(self._regions_data))

        # Hidden DLLs
        # Same classification the unlinked_module rule scores, so the tab never shows
        # data files (fonts, .mui) the rule deliberately ignores.
        rule_cfg = (case.config.get("rules") or {}).get("unlinked_module") or {}
        how = {"partial": "removed from some lists", "outside": "outside Windows, in no list"}
        hidden = [(m, k) for m in snap.modules_for(p.pid)
                  if (k := hidden_module_kind(m, rule_cfg))]
        _fill(self.modules, [[how[k], f"{m.base:#x}", _yn(m.in_load), _yn(m.in_init),
                              _yn(m.in_mem), m.mapped_path or "—"] for m, k in hidden],
              mono_cols=(1, 5))
        self._set_tab(self.tab_modules, "Hidden DLLs", len(hidden))

        # Network
        conns = snap.connections_for(p.pid)
        _fill(self.network, [[c.proto, f"{c.local_addr}:{c.local_port}",
                              f"{c.foreign_addr}:{c.foreign_port}", c.state or "",
                              c.created or ""] for c in conns], mono_cols=(1, 2))
        self._set_tab(self.tab_network, "Network", len(conns))

        # Children
        self.children.clear()
        for child in sorted(snap.children_of(p.pid), key=lambda c: c.pid):
            cf = next((f for f in case.scores.findings if f.process.pid == child.pid), None)
            score = f"   score {cf.score}" if cf and cf.score else ""
            item = QListWidgetItem(f"{child.name}  (PID {child.pid}){score}")
            item.setData(Qt.ItemDataRole.UserRole, child.pid)
            if cf and cf.score:
                item.setForeground(severity_color(severity(cf.score, case.config)))
            self.children.addItem(item)
        self._set_tab(self.tab_children, "Children", self.children.count())

        # Code: imports, strings and Ghidra results of the extracted files
        files = snap.files_for(p.pid)
        gone = {e["original"] for e in deleted_files(case.root, p.pid)}
        self.code.set_files(files, self.ghidra_available, deleted=gone)
        ghidra_done = sum(1 for f in files if f.ghidra and f.ghidra.get("ok"))
        label = f"Code ({len(files)})" if files else "Code"
        self.tabs.setTabText(self.tab_code, label + (" ✓" if ghidra_done else ""))

        if not self.tabs.isTabEnabled(self.tabs.currentIndex()):
            self.tabs.setCurrentIndex(self.tab_why)

    def _update_quarantine(self, case: LoadedCase, pid: int):
        raw, quarantined = dumped_regions(case.root, case.snapshot, pid)
        if raw and quarantined:
            text = (f"{raw} extracted file{'s' if raw != 1 else ''} on disk, "
                    f"{quarantined} quarantined")
        elif raw:
            text = (f"{raw} extracted file{'s' if raw != 1 else ''} on disk "
                    f"(raw, not quarantined)")
        elif quarantined:
            text = f"Quarantined: {quarantined} file{'s' if quarantined != 1 else ''}"
        else:
            text = ""
        gone = len(deleted_files(case.root, pid))
        if gone:
            note = f"{gone} file{'s' if gone != 1 else ''} deleted (fingerprints kept)"
            text = f"{text}   ·   {note}" if text else note
        has_exe = bool(case.snapshot.executables_for(pid))
        self.x_button.setVisible(not has_exe and pid != 4)  # System has no executable
        self.q_status.setText(text)
        self.q_status.setVisible(bool(text))
        self.q_button.setVisible(raw > 0)
        self.r_button.setVisible(quarantined > 0)
        self.d_button.setVisible(raw + quarantined > 0)

    @staticmethod
    def _file_size(case: LoadedCase, exe) -> int:
        from memtriage.quarantine import quarantine_path, read_header
        raw = case.root / exe.dump_file
        if raw.is_file():
            return raw.stat().st_size
        q = quarantine_path(case.root, exe.dump_file)
        try:
            return int(read_header(q)[0]["size"])
        except (OSError, ValueError, KeyError):
            return 1

    def _set_tab(self, index: int, label: str, count: int):
        self.tabs.setTabText(index, f"{label} ({count})" if count else label)
        self.tabs.setTabEnabled(index, count > 0)

    def _lineage_html(self, case: LoadedCase, p: Process) -> str:
        chain, seen = [], {p.pid}
        cur = p
        while cur.ppid in case.snapshot.processes and cur.ppid not in seen:
            cur = case.snapshot.processes[cur.ppid]
            seen.add(cur.pid)
            chain.append(cur)
        if not chain:
            return ""
        parts = [f'<a href="{a.pid}">{html.escape(a.name or "?")}</a>' for a in reversed(chain)]
        parts.append(f"<b>{html.escape(p.name or '?')}</b>")
        return " › ".join(parts)

    # --- selections --------------------------------------------------------------------
    def _show_evidence(self, item: QTreeWidgetItem | None, _prev=None):
        if item is None:
            self.evidence.clear()
            return
        evidence = item.data(0, Qt.ItemDataRole.UserRole) or {}
        self.evidence.setPlainText(json.dumps(evidence, indent=2, default=str))

    def _show_region(self, row: int):
        if row < 0 or row >= len(self._regions_data) or self.case is None:
            self.hex.clear()
            return
        r = self._regions_data[row]
        data, source = region_bytes(self.case.root, r["dump_file"], r["hexdump"])
        if not data:
            self.hex.setPlainText("No bytes available for this item.")
            self.hex_note.setText("")
            return
        self.hex.setPlainText("\n".join(hex_lines(data, r["start"])))
        if source == "dump":
            self.hex_note.setText(f"First {len(data):,} bytes of {r['dump_file']}")
        elif source == "quarantine":
            self.hex_note.setText(f"Quarantined. First {len(data):,} bytes, decoded in memory "
                                  f"only (the file on disk stays defanged).")
        else:
            self.hex_note.setText("Region was not dumped; showing the bytes Volatility printed.")
