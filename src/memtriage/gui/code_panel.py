"""The "Code" tab: what memtriage learned from a process's extracted files.

Per file: imports, strings (filterable), and, when Ghidra ran, which functions call
notable APIs and their decompiled C. Everything here came out of a malicious binary, so
it is only ever shown in plain-text widgets.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from memtriage.gui.theme import mono_font, plain_label

MAX_LIST = 5000


class CodePanel(QWidget):
    ghidra_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._files = []
        self.file_box = QComboBox()
        self.file_box.currentIndexChanged.connect(self._show_file)
        self.summary = plain_label()
        self.ghidra_btn = QPushButton("Analyze with Ghidra")
        self.ghidra_btn.setToolTip("Find which functions call notable APIs and decompile them "
                                   "(about 10-60 s per program).")
        self.ghidra_btn.clicked.connect(self.ghidra_requested.emit)
        top = QHBoxLayout()
        top.addWidget(self.file_box, 1)
        top.addWidget(self.ghidra_btn)

        # Ghidra: notable API -> calling functions, and decompiled C
        self.callers = QTreeWidget()
        self.callers.setHeaderLabels(["API", "Called from"])
        self.callers.setRootIsDecorated(False)
        self.callers.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.functions = QListWidget()
        self.functions.currentRowChanged.connect(self._show_c)
        self.c_code = QPlainTextEdit(readOnly=True)
        self.c_code.setFont(mono_font())
        self.c_code.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.c_code.setPlaceholderText("Decompiled C appears here after Ghidra analysis.")
        left = QSplitter(Qt.Orientation.Vertical)
        left.addWidget(self.callers)
        left.addWidget(self.functions)
        ghidra_view = QSplitter(Qt.Orientation.Horizontal)
        ghidra_view.addWidget(left)
        ghidra_view.addWidget(self.c_code)
        ghidra_view.setSizes([260, 520])
        self.ghidra_note = plain_label()
        ghidra_tab = QWidget()
        g_lay = QVBoxLayout(ghidra_tab)
        g_lay.setContentsMargins(0, 0, 0, 0)
        g_lay.addWidget(self.ghidra_note)
        g_lay.addWidget(ghidra_view, 1)

        self.imports = QListWidget()
        self.imports.setFont(mono_font())
        self.strings = QListWidget()
        self.strings.setFont(mono_font())
        self.string_filter = QLineEdit()
        self.string_filter.setPlaceholderText("Filter strings")
        self.string_filter.setClearButtonEnabled(True)
        self.string_filter.textChanged.connect(self._fill_strings)
        strings_tab = QWidget()
        s_lay = QVBoxLayout(strings_tab)
        s_lay.setContentsMargins(0, 0, 0, 0)
        s_lay.addWidget(self.string_filter)
        s_lay.addWidget(self.strings, 1)

        self.yara = QTreeWidget()
        self.yara.setHeaderLabels(["Rule / string", "Offset", "Matched data"])
        self.yara.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.yara.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.yara_note = plain_label()
        yara_tab = QWidget()
        y_lay = QVBoxLayout(yara_tab)
        y_lay.setContentsMargins(0, 0, 0, 0)
        y_lay.addWidget(self.yara_note)
        y_lay.addWidget(self.yara, 1)

        self.tabs = QTabWidget()
        self.tab_yara = self.tabs.addTab(yara_tab, "YARA")
        self.tab_ghidra = self.tabs.addTab(ghidra_tab, "Ghidra")
        self.tab_imports = self.tabs.addTab(self.imports, "Imports")
        self.tab_strings = self.tabs.addTab(strings_tab, "Strings")

        self.empty = plain_label("No extracted files for this process. Extract its "
                                 "executable first (button above).")
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.summary)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(self.empty)

    # --- population ------------------------------------------------------------------
    def set_files(self, files: list, ghidra_available: bool,
                  deleted: set[str] | None = None) -> None:
        self._files = sorted(files, key=lambda f: (f.kind != "executable", f.file))
        self._deleted = deleted or set()
        self._ghidra_available = ghidra_available
        self.file_box.blockSignals(True)
        self.file_box.clear()
        for f in self._files:
            g = " · Ghidra" if f.ghidra and f.ghidra.get("ok") else ""
            gone = " · deleted" if f.file in self._deleted else ""
            self.file_box.addItem(f"{f.kind}: {f.file.rsplit('/', 1)[-1]}{g}{gone}")
        self.file_box.blockSignals(False)
        has = bool(self._files)
        for w in (self.file_box, self.summary, self.tabs):
            w.setVisible(has)
        self.empty.setVisible(not has)
        self.ghidra_btn.setVisible(has)
        self.ghidra_btn.setEnabled(has and ghidra_available)
        if not ghidra_available:
            self.ghidra_btn.setToolTip("Ghidra was not found: set its folder under "
                                       "Tools → Ghidra folder.")
        if has:
            self.file_box.setCurrentIndex(0)
            self._show_file(0)

    def _show_file(self, index: int) -> None:
        if index < 0 or index >= len(self._files):
            return
        f = self._files[index]
        g = f.ghidra or {}
        arch = f" {f.arch}" if f.arch else ""
        kind = f"PE{arch}" if f.is_pe else "raw code"
        gone = (" · file deleted, analysis kept" if f.file in self._deleted else "")
        self.summary.setText(f"{kind} · {f.size:,} bytes · {len(f.imports)} imports · "
                             f"{len(f.strings):,} strings · SHA-256 {f.sha256}{gone}")
        self.ghidra_btn.setEnabled(self._ghidra_available and f.file not in self._deleted)

        self.ghidra_btn.setText("Re-run Ghidra" if g.get("ok") else "Analyze with Ghidra")
        self.callers.clear()
        self.functions.clear()
        self.c_code.clear()
        self._decompiled = g.get("decompiled") or []
        if g.get("ok"):
            for api, callers in sorted((g.get("api_callers") or {}).items()):
                names = ", ".join(c["function"] for c in callers[:6])
                more = f" (+{len(callers) - 6})" if len(callers) > 6 else ""
                self.callers.addTopLevelItem(QTreeWidgetItem([api, names + more]))
            for d in self._decompiled:
                self.functions.addItem(f"{d['function']}  @ {d['address']}")
            self.ghidra_note.setText(
                f"Ghidra {g.get('ghidra_version', '')}: {g.get('functions', 0):,} functions, "
                f"{len(g.get('api_callers') or {})} notable APIs called, "
                f"{len(self._decompiled)} function(s) decompiled ({g.get('seconds', 0)} s).")
            if self._decompiled:
                self.functions.setCurrentRow(0)
        elif g:
            self.ghidra_note.setText(f"Ghidra could not analyze this file: {g.get('error')}")
        else:
            self.ghidra_note.setText("Not analyzed with Ghidra yet." if self._ghidra_available
                                     else "Ghidra was not found, so only imports and strings "
                                          "are shown.")
        self.tabs.setTabText(self.tab_ghidra, f"Ghidra ({len(self._decompiled)})"
                             if g.get("ok") else "Ghidra")

        self.yara.clear()
        y = f.yara or {}
        matches = [m for m in (y.get("matches") or []) if not m["rule"].startswith("(")]
        for m in matches:
            score = (m.get("meta") or {}).get("score")
            desc = (m.get("meta") or {}).get("description", "")
            top = QTreeWidgetItem([m["rule"] + (f"  (score {score})" if score is not None
                                                else ""), "", desc])
            for s in m.get("strings", []):
                child = QTreeWidgetItem([s["id"], f"{s['offset']:#x}", s["data"]])
                child.setFont(2, mono_font())
                top.addChild(child)
            self.yara.addTopLevelItem(top)
            top.setExpanded(True)
        if not y:
            self.yara_note.setText("Not scanned with YARA yet.")
        elif matches:
            self.yara_note.setText(f"{len(matches)} rule(s) matched.")
        else:
            self.yara_note.setText("No YARA rule matched this file.")
        self.tabs.setTabText(self.tab_yara, f"YARA ({len(matches)})" if matches else "YARA")

        self.imports.clear()
        self.imports.addItems(f.imports[:MAX_LIST])
        self.tabs.setTabText(self.tab_imports, f"Imports ({len(f.imports)})")
        self._fill_strings()

    def _fill_strings(self, *_):
        index = self.file_box.currentIndex()
        if index < 0 or index >= len(self._files):
            return
        f = self._files[index]
        q = self.string_filter.text().strip().lower()
        shown = [s for s in f.strings if q in s.lower()] if q else f.strings
        self.strings.clear()
        self.strings.addItems(shown[:MAX_LIST])
        self.tabs.setTabText(self.tab_strings, f"Strings ({len(f.strings):,})")

    def _show_c(self, row: int) -> None:
        if 0 <= row < len(self._decompiled):
            self.c_code.setPlainText(self._decompiled[row]["c"])
