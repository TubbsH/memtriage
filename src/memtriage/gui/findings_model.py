"""Qt table model for the ranked findings, plus the filter used by the search box,
severity buttons and the "show unflagged" toggle."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QSortFilterProxyModel, Qt

from memtriage.gui.theme import SEVERITY_ORDER, severity_color
from memtriage.models import ProcessFinding
from memtriage.scoring import severity

COLUMNS = ["Score", "Severity", "Process", "PID", "PPID", "Signals", "Top reason"]
SORT_ROLE = Qt.ItemDataRole.UserRole + 1
FINDING_ROLE = Qt.ItemDataRole.UserRole + 2


class FindingsModel(QAbstractTableModel):
    def __init__(self, findings: list[ProcessFinding] | None = None, config: dict | None = None,
                 parent=None):
        super().__init__(parent)
        self._rows: list[tuple[ProcessFinding, str, str]] = []
        self._quarantined: set[int] = set()
        self.set_findings(findings or [], config or {})

    def set_findings(self, findings: list[ProcessFinding], config: dict,
                     quarantined: set[int] | None = None) -> None:
        self.beginResetModel()
        self._quarantined = set(quarantined or ())
        self._rows = []
        for f in findings:
            text = " ".join([f.process.name, str(f.process.pid),
                             *(s.reason for s in f.signals)]).lower()
            self._rows.append((f, severity(f.score, config), text))
        self.endResetModel()

    def finding(self, row: int) -> ProcessFinding:
        return self._rows[row][0]

    def row_for_pid(self, pid: int) -> int | None:
        for i, (f, _, _) in enumerate(self._rows):
            if f.process.pid == pid:
                return i
        return None

    # --- Qt model API ------------------------------------------------------------------
    def rowCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(self._rows)

    def columnCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        f, sev, text = self._rows[index.row()]
        p, col = f.process, index.column()

        if role == FINDING_ROLE:
            return f
        if role == SORT_ROLE:
            return [f.score, SEVERITY_ORDER[::-1].index(sev), p.name.lower(), p.pid,
                    p.ppid if p.ppid is not None else -1, len(f.signals),
                    f.signals[0].reason if f.signals else ""][col]
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return str(f.score)
            if col == 1:
                return sev.upper() if sev != "none" else ""
            if col == 2:
                tags = []
                if p.sources == {"psscan"}:
                    tags.append("unlinked")
                if p.exited:
                    tags.append("exited")
                if p.pid in self._quarantined:
                    tags.append("quarantined")
                return p.name + (f"  [{', '.join(tags)}]" if tags else "")
            if col == 3:
                return str(p.pid)
            if col == 4:
                return "" if p.ppid is None else str(p.ppid)
            if col == 5:
                return str(len(f.signals)) if f.signals else ""
            if col == 6:
                if not f.signals:
                    return ""
                extra = f"  (+{len(f.signals) - 1} more)" if len(f.signals) > 1 else ""
                return f.signals[0].reason + extra
        if role == Qt.ItemDataRole.ForegroundRole and col in (0, 1) and f.score > 0:
            return severity_color(sev)
        if role == Qt.ItemDataRole.TextAlignmentRole and col in (0, 3, 4, 5):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        if role == Qt.ItemDataRole.ToolTipRole and col == 6 and f.signals:
            return "\n".join(f"+{s.weight}  {s.reason}" for s in f.signals)
        if role == Qt.ItemDataRole.UserRole:  # filter data
            return (sev, f.score, text)
        return None


class FindingsFilter(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSortRole(SORT_ROLE)
        self._text = ""
        self._severity: str | None = None
        self._show_clean = False

    def _change(self, attr: str, value) -> None:
        # Qt 6.10+ wants begin/endFilterChange; older Qt only has invalidateFilter.
        if hasattr(self, "beginFilterChange"):
            self.beginFilterChange()
            setattr(self, attr, value)
            self.endFilterChange(QSortFilterProxyModel.Direction.Rows)
        else:
            setattr(self, attr, value)
            self.invalidateFilter()

    def set_text(self, text: str) -> None:
        self._change("_text", text.strip().lower())

    def set_severity(self, sev: str | None) -> None:
        self._change("_severity", sev)

    def set_show_clean(self, show: bool) -> None:
        self._change("_show_clean", show)

    def filterAcceptsRow(self, row, parent):
        sev, score, text = self.sourceModel().index(row, 0, parent).data(Qt.ItemDataRole.UserRole)
        if score == 0 and not self._show_clean:
            return False
        if self._severity and sev != self._severity:
            return False
        return not self._text or self._text in text
