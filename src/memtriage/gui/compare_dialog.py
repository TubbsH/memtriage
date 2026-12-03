"""Case comparison window: two cases side by side (memtriage.compare)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
)

from memtriage import compare
from memtriage.gui.theme import plain_label

MAX_ROWS = 1000


class CompareDialog(QDialog):
    """Shows a :class:`memtriage.compare.Comparison`. Double-clicking a finding row asks
    the main window to open that process (in case A, the open one) via ``open_pid``."""

    def __init__(self, comp: compare.Comparison, config: dict | None = None, parent=None,
                 open_pid=None):
        super().__init__(parent)
        self.comp, self.config, self.open_pid = comp, config, open_pid
        a, b = comp.label_a, comp.label_b
        self.setWindowTitle(f"Compare: {a} vs {b}")
        self.resize(1000, 680)
        layout = QVBoxLayout(self)
        head = (f"A: {a} ({comp.os_a}, {comp.flagged_a} of {comp.processes_a} processes "
                f"flagged)\nB: {b} ({comp.os_b}, {comp.flagged_b} of {comp.processes_b} "
                f"processes flagged)\n\n{comp.summary()}.")
        for note in ([comp.os_mismatch] if comp.os_mismatch else []) + comp.notes:
            head += f"\nNote: {note}"
        layout.addWidget(plain_label(head))

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Item", a, b])
        self.tree.setColumnWidth(0, 420)
        self.tree.setColumnWidth(1, 250)
        self.tree.itemDoubleClicked.connect(self._activated)
        layout.addWidget(self.tree, 1)
        self._fill()

        buttons = QHBoxLayout()
        for text, slot in (("Save as HTML…", self.save_html), ("Save as JSON…",
                                                               self.save_json)):
            btn = QPushButton(text)
            btn.clicked.connect(slot)
            buttons.addWidget(btn)
        buttons.addStretch(1)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        buttons.addWidget(close)
        layout.addLayout(buttons)

    # --- tree ------------------------------------------------------------------------------
    def _group(self, title: str, rows: list[tuple[str, str, str, int | None]],
               expand: bool | None = None) -> QTreeWidgetItem:
        top = QTreeWidgetItem([f"{title} ({len(rows)})", "", ""])
        font = top.font(0)
        font.setBold(True)
        top.setFont(0, font)
        for item_text, col_a, col_b, pid in rows[:MAX_ROWS]:
            item = QTreeWidgetItem([item_text, col_a, col_b])
            for col, text in enumerate((item_text, col_a, col_b)):
                item.setToolTip(col, text)
            item.setData(0, Qt.ItemDataRole.UserRole, pid)
            top.addChild(item)
        self.tree.addTopLevelItem(top)
        top.setExpanded(expand if expand is not None else 0 < len(rows) <= 30)
        return top

    def _fill(self):
        c = self.comp
        self._group("Shared indicators", [
            (f"{compare.KINDS.get(i.kind, i.kind)}: {i.value}", ", ".join(i.where_a),
             ", ".join(i.where_b), None) for i in c.shared], expand=True)

        def score(value):
            return "not running" if value is None else str(value)

        rows = []
        for r in c.findings:
            extra = []
            if r.new_signals and r.score_a is not None:
                extra.append("new: " + ", ".join(r.new_signals))
            if r.gone_signals and r.score_b is not None:
                extra.append("gone: " + ", ".join(r.gone_signals))
            text = f"{r.name}: {r.change}" + (f"  ({'; '.join(extra)})" if extra else "")
            rows.append((text, score(r.score_a), score(r.score_b), r.pid_a))
        self._group("Findings by process name", rows, expand=True)
        for title, ch in (("Programs", c.programs), ("Services", c.services),
                          ("Autostart entries", c.autostarts),
                          ("Listening ports", c.listeners),
                          ("Scheduled tasks", c.tasks), ("Typed commands", c.commands)):
            self._group(title, [(x, "only here", "", None) for x in ch.a] +
                        [(x, "", "only here", None) for x in ch.b])
        others = [i for i in c.indicators if not i.shared]
        self._group("Indicators in one case only", [
            (f"{compare.KINDS.get(i.kind, i.kind)}: {i.value}", ", ".join(i.where_a),
             ", ".join(i.where_b), None) for i in others], expand=False)

    def _activated(self, item, _column):
        pid = item.data(0, Qt.ItemDataRole.UserRole)
        if pid is not None and self.open_pid is not None:
            self.open_pid(int(pid))

    # --- saving ----------------------------------------------------------------------------
    def _save(self, title, suffix, filt, writer):
        default = str(Path(self.comp.case_a) / f"compare_{self.comp.label_b}{suffix}")
        path, _ = QFileDialog.getSaveFileName(self, title, default, filt)
        if not path:
            return
        try:
            writer(Path(path))
        except OSError as exc:
            QMessageBox.critical(self, title, f"Could not write {path}:\n{exc}")
            return
        QMessageBox.information(self, title, f"Comparison written to:\n{path}")

    def save_html(self):
        self._save("Save comparison", ".html", "HTML (*.html)",
                   lambda p: compare.write_html(self.comp, p, self.config))

    def save_json(self):
        self._save("Save comparison", ".json", "JSON (*.json)",
                   lambda p: compare.write_json(self.comp, p))
