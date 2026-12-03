"""The view of one open case: severity summary, ranked findings with the detail panel,
the process tree, and plugin status."""

from __future__ import annotations

from PySide6.QtCore import QItemSelectionModel, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from memtriage.gui.findings_model import FINDING_ROLE, FindingsFilter, FindingsModel
from memtriage.gui.process_detail import ProcessDetail
from memtriage.gui.theme import SEVERITY_COLORS, mono_font, plain_label, severity_color
from memtriage.pipeline import LoadedCase
from memtriage.quarantine import list_quarantine
from memtriage.scoring import severity


class SeverityButton(QPushButton):
    def __init__(self, sev: str, parent=None):
        super().__init__(parent)
        self.sev = sev
        self.setCheckable(True)
        self.setMinimumWidth(110)
        color = SEVERITY_COLORS[sev]
        self.setStyleSheet(
            f"QPushButton {{ border: 1px solid palette(mid); border-left: 4px solid {color};"
            f" border-radius: 6px; padding: 6px 12px; text-align: left; }}"
            f"QPushButton:checked {{ border: 2px solid {color}; border-left: 4px solid {color};"
            f" }}")

    def set_count(self, n: int):
        self.setText(f"{n}  {self.sev}")
        self.setToolTip(f"Show only {self.sev} processes (click again to show all)")


class CaseView(QWidget):
    status_message = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.case: LoadedCase | None = None

        # summary bar
        self.sev_buttons = {s: SeverityButton(s) for s in ("critical", "high", "medium", "low")}
        summary = QHBoxLayout()
        for btn in self.sev_buttons.values():
            btn.toggled.connect(lambda on, b=btn: self._severity_toggled(b, on))
            summary.addWidget(btn)
        self.totals = QLabel()
        summary.addSpacing(12)
        summary.addWidget(self.totals)
        summary.addStretch(1)
        self.skipped = QLabel()
        self.skipped.setWordWrap(True)
        self.skipped.setStyleSheet(f"QLabel {{ border: 1px solid {SEVERITY_COLORS['medium']};"
                                   f" border-left-width: 4px; border-radius: 6px;"
                                   f" padding: 6px 10px; }}")

        # findings tab
        self.model = FindingsModel()
        self.proxy = FindingsFilter()
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        for col in range(6):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self.table.selectionModel().currentRowChanged.connect(self._row_changed)

        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by name, PID or reason   (Ctrl+F)")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.proxy.set_text)
        self.show_clean = QCheckBox("Show unflagged")
        self.show_clean.toggled.connect(self.proxy.set_show_clean)
        self.empty_note = plain_label("No processes match the current filter.")
        self.empty_note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_note.hide()
        for signal in (self.proxy.rowsInserted, self.proxy.rowsRemoved, self.proxy.modelReset,
                       self.proxy.layoutChanged):
            signal.connect(self._update_empty)

        left = QWidget()
        left_lay = QVBoxLayout(left)
        left_lay.setContentsMargins(0, 0, 0, 0)
        tools = QHBoxLayout()
        tools.addWidget(self.search, 1)
        tools.addWidget(self.show_clean)
        left_lay.addLayout(tools)
        left_lay.addWidget(self.table, 1)
        left_lay.addWidget(self.empty_note)

        self.detail = ProcessDetail()
        self.detail.navigate.connect(self.select_pid)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(left)
        split.addWidget(self.detail)
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 1)
        split.setSizes([640, 720])  # hex view needs ~80 columns

        # tree tab
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Process", "PID", "Score", "Command line"])
        self.tree.setAlternatingRowColors(True)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.itemActivated.connect(
            lambda item, _col: self.select_pid(item.data(0, Qt.ItemDataRole.UserRole)))
        tree_tab = QWidget()
        tree_lay = QVBoxLayout(tree_tab)
        tree_lay.addWidget(plain_label("Double-click a process to open it in Findings. "
                                       "Processes whose parent is not in the image start "
                                       "their own branch."))
        tree_lay.addWidget(self.tree, 1)

        # plugins tab
        self.plugins = QTableWidget(0, 5)
        self.plugins.setHorizontalHeaderLabels(["Plugin", "Status", "Rows", "Time", "Error"])
        self.plugins.verticalHeader().setVisible(False)
        self.plugins.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.plugins.horizontalHeader().setStretchLastSection(True)
        self.plugins.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents)

        # system findings: persistence not tied to one running process
        self.system = QTableWidget(0, 3)
        self.system.setHorizontalHeaderLabels(["Severity", "Finding", "Where"])
        self.system.verticalHeader().setVisible(False)
        self.system.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.system.setWordWrap(True)
        self.system.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents)
        self.system.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.system.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents)
        system_tab = QWidget()
        sys_lay = QVBoxLayout(system_tab)
        sys_lay.addWidget(plain_label(
            "Findings that don't belong to one running process: autostart (Run / RunOnce) "
            "entries, services and scheduled tasks that start programs from user-writable "
            "folders or launch shells (the program may not even be running at capture "
            "time), and suspicious commands typed into console windows."))
        sys_lay.addWidget(self.system, 1)

        # MITRE ATT&CK: tactic -> technique -> evidence
        self.attack = QTreeWidget()
        self.attack.setHeaderLabels(["Tactic / technique", "Name / evidence", "PIDs",
                                     "Top score"])
        self.attack.setWordWrap(True)
        self.attack.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.attack.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.attack.header().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.attack.header().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.attack.header().setStretchLastSection(False)
        self.attack.itemActivated.connect(self._attack_activated)
        attack_tab = QWidget()
        att_lay = QVBoxLayout(attack_tab)
        att_lay.addWidget(plain_label(
            "MITRE ATT&CK techniques the evidence suggests, by tactic. A mapping says what "
            "the evidence is consistent with, not that the technique was proven. "
            "Double-click a technique to open its first process; File → Export ATT&CK "
            "Navigator layer saves the map for the ATT&CK Navigator."))
        att_lay.addWidget(self.attack, 1)

        # baseline diff: what this image has that the clean baseline doesn't
        self.baseline_note = plain_label()
        self.baseline_tree = QTreeWidget()
        self.baseline_tree.setHeaderLabels(["What's new", "PID", "Details"])
        self.baseline_tree.setWordWrap(True)
        self.baseline_tree.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents)
        self.baseline_tree.header().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents)
        self.baseline_tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.baseline_tree.itemActivated.connect(self._attack_activated)
        baseline_tab = QWidget()
        base_lay = QVBoxLayout(baseline_tab)
        base_lay.addWidget(self.baseline_note)
        base_lay.addWidget(self.baseline_tree, 1)

        # commands typed into consoles, and scheduled tasks
        def table(headers, stretch):
            t = QTableWidget(0, len(headers))
            t.setHorizontalHeaderLabels(headers)
            t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            t.verticalHeader().setVisible(False)
            t.setSortingEnabled(True)
            for c in range(len(headers)):
                t.horizontalHeader().setSectionResizeMode(
                    c, QHeaderView.ResizeMode.Stretch if c == stretch
                    else QHeaderView.ResizeMode.ResizeToContents)
            return t

        self.commands = table(["Console host PID", "Program", "Slot", "Command", "Concern"],
                              3)
        self.tasks = table(["Task", "Enabled", "Trigger", "Runs", "Created", "Last run",
                            "Concern"], 3)
        self.commands_note = plain_label()
        self.tasks_note = plain_label()
        cmd_split = QSplitter(Qt.Orientation.Vertical)
        for note, widget in ((self.commands_note, self.commands),
                             (self.tasks_note, self.tasks)):
            box = QWidget()
            lay = QVBoxLayout(box)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.addWidget(note)
            lay.addWidget(widget, 1)
            cmd_split.addWidget(box)

        self.tabs = QTabWidget()
        self.tabs.addTab(split, "Findings")
        self.tabs.addTab(tree_tab, "Process tree")
        self.tabs.addTab(self.plugins, "Plugins")
        self.tab_system = self.tabs.addTab(system_tab, "System")
        self.tab_commands = self.tabs.addTab(cmd_split, "Commands && tasks")
        self.tab_attack = self.tabs.addTab(attack_tab, "ATT&&CK")
        self.tab_baseline = self.tabs.addTab(baseline_tab, "Baseline")

        layout = QVBoxLayout(self)
        layout.addLayout(summary)
        layout.addWidget(self.skipped)
        layout.addWidget(self.tabs, 1)

    # --- loading -----------------------------------------------------------------------
    def set_case(self, case: LoadedCase):
        self.case = case
        scores = case.scores
        selected = self.current_pid()
        quarantined = {e.pid for e in list_quarantine(case.root) if e.pid is not None}
        self.model.set_findings(scores.findings, case.config, quarantined)
        self.table.sortByColumn(self.table.horizontalHeader().sortIndicatorSection(),
                                self.table.horizontalHeader().sortIndicatorOrder())

        counts = {}
        for f in scores.findings:
            sev = severity(f.score, case.config)
            counts[sev] = counts.get(sev, 0) + 1
        for sev, btn in self.sev_buttons.items():
            btn.set_count(counts.get(sev, 0))
        flagged = sum(1 for f in scores.findings if f.score > 0)
        plugins = case.plugin_results
        ok = sum(1 for p in plugins if p["ok"])
        system = (f"   ·   {len(scores.system)} system finding"
                  f"{'s' if len(scores.system) != 1 else ''}" if scores.system else "")
        self.totals.setText(f"{flagged} of {len(scores.findings)} processes flagged{system}   ·   "
                            f"{ok}/{len(plugins)} plugins ok")

        if scores.skipped_rules:
            lines = ", ".join(f"{rule} (needs {', '.join(m)})"
                              for rule, m in scores.skipped_rules.items())
            self.skipped.setText(f"Not checked, because a plugin failed: {lines}. "
                                 f"A clean result for these rules means nothing.")
            self.skipped.show()
        else:
            self.skipped.hide()

        self._fill_tree(case)
        self._fill_plugins(plugins)
        self._fill_system(case)
        self._fill_commands(case)
        self._fill_attack(case)
        self._fill_baseline(case)
        if selected is None or not self.select_pid(selected, switch_tab=False):
            self._select_first()
        self._update_empty()

    def _fill_tree(self, case: LoadedCase):
        self.tree.clear()
        procs = case.snapshot.processes
        score_of = {f.process.pid: f.score for f in case.scores.findings}

        def add(parent_item, proc, seen):
            score = score_of.get(proc.pid, 0)
            tags = (" [unlinked]" if proc.sources == {"psscan"} else "") + \
                   (" [exited]" if proc.exited else "")
            item = QTreeWidgetItem([proc.name + tags, str(proc.pid),
                                    str(score) if score else "", proc.cmdline or ""])
            item.setData(0, Qt.ItemDataRole.UserRole, proc.pid)
            item.setFont(3, mono_font())
            if score:
                color = severity_color(severity(score, case.config))
                item.setForeground(0, color)
                item.setForeground(2, color)
            if parent_item is None:
                self.tree.addTopLevelItem(item)
            else:
                parent_item.addChild(item)
            for child in sorted(case.snapshot.children_of(proc.pid), key=lambda c: c.pid):
                if child.pid not in seen:
                    add(item, child, seen | {child.pid})

        roots = [p for p in procs.values() if p.ppid not in procs or p.ppid == p.pid]
        for root in sorted(roots, key=lambda p: p.pid):
            add(None, root, {root.pid})
        self.tree.expandAll()

    def _fill_system(self, case: LoadedCase):
        items = case.scores.system
        self.system.setRowCount(len(items))
        for r, sf in enumerate(items):
            sev = severity(sf.weight, case.config)
            badge = QTableWidgetItem(f"{sev.upper()} ({sf.weight})")
            badge.setForeground(severity_color(sev))
            ev = sf.evidence
            if ev.get("task"):
                where = f"task {ev['task']}"
                for label, k in (("created", "created"), ("last run", "last_run")):
                    if ev.get(k):
                        where += f"\n{label} {ev[k]}"
            elif ev.get("host_pid") is not None:
                where = f"console history of PID {ev['host_pid']}"
            else:
                where = ev.get("key") or (f"service {ev.get('service')}"
                                          if ev.get("service") else "")
            if ev.get("last_write"):
                where += f"\nlast written {ev['last_write']}"
            reason = QTableWidgetItem(sf.reason)
            reason.setToolTip(sf.reason)
            where_item = QTableWidgetItem(where)
            where_item.setFont(mono_font())
            for c, item in enumerate((badge, reason, where_item)):
                self.system.setItem(r, c, item)
        self.system.resizeRowsToContents()
        self.tabs.setTabText(self.tab_system, f"System ({len(items)})" if items else "System")

    def _fill_commands(self, case: LoadedCase):
        snap, ok = case.snapshot, case.snapshot.plugin_ok
        concern = {}
        for sf in case.scores.system:
            ev = sf.evidence
            if sf.id == "console_command":
                concern[("cmd", ev.get("host_pid"), ev.get("slot"), ev.get("command"))] = \
                    ", ".join(ev.get("matched") or [])
            elif sf.id in ("suspicious_task", "baseline_new_task"):
                text = sf.reason.split(":", 1)[0]
                key = ("task", ev.get("task"))
                concern[key] = "; ".join(x for x in (concern.get(key), text) if x)

        def fill(widget, rows):
            widget.setSortingEnabled(False)
            widget.setRowCount(len(rows))
            for r, (values, flagged) in enumerate(rows):
                for c, value in enumerate(values):
                    item = QTableWidgetItem()
                    if isinstance(value, int):
                        item.setData(Qt.ItemDataRole.DisplayRole, value)
                    else:
                        text = "" if value is None else str(value)
                        item.setText(text if len(text) <= 120 else text[:117] + "...")
                        item.setToolTip(text)
                    if flagged:
                        item.setForeground(severity_color("high"))
                    widget.setItem(r, c, item)
            widget.setSortingEnabled(True)

        rows = []
        for c in snap.commands:
            why = concern.get(("cmd", c.pid, c.slot, c.command), "")
            rows.append(((c.pid, c.application, c.slot, c.command, why), bool(why)))
        fill(self.commands, rows)
        for col in (3,):
            for r in range(self.commands.rowCount()):
                self.commands.item(r, col).setFont(mono_font())
        if not ok.get("cmdhistory", False):
            note = ("Commands typed into console windows: not collected for this case "
                    "(analyzed before memtriage read console history, or the plugin "
                    "failed; see Plugins).")
        else:
            note = (f"Commands typed into console windows ({len(snap.commands)}), recovered "
                    "from each console host's history. Commands run by programs (not "
                    "typed) are in each process's command line instead.")
        self.commands_note.setText(note)

        rows = []
        for t in snap.tasks:
            why = concern.get(("task", t.name), "")
            enabled = "" if t.enabled is None else ("yes" if t.enabled else "no")
            rows.append(((t.name, enabled, t.trigger, t.command or "", t.created, t.last_run,
                          why), bool(why)))
        fill(self.tasks, rows)
        if not ok.get("schtasks", False):
            note = "Scheduled tasks: not collected for this case."
        else:
            note = f"Scheduled tasks ({len(snap.tasks)}) from the registry's task cache."
            if snap.tasks and not any(t.action for t in snap.tasks):
                note += (" This Windows version (7 or older) keeps each task's program in a "
                         "file, not the registry, so \"Runs\" is empty; compare with a "
                         "baseline or another case to spot new tasks.")
        self.tasks_note.setText(note)
        n = len(snap.commands)
        self.tabs.setTabText(self.tab_commands,
                             f"Commands && tasks ({n} typed)" if n else "Commands && tasks")

    def _fill_attack(self, case: LoadedCase):
        from memtriage.attack import TACTIC_ORDER, observed

        self.attack.clear()
        techniques = observed(case.scores)
        by_tactic: dict[str, list] = {}
        for o in techniques:
            for tac in o.tactics or ("other",):
                by_tactic.setdefault(tac, []).append(o)
        order = sorted(by_tactic, key=lambda t: TACTIC_ORDER.index(t)
                       if t in TACTIC_ORDER else 99)
        for tac in order:
            top = QTreeWidgetItem([tac.replace("-", " ").title(), "", "", ""])
            font = top.font(0)
            font.setBold(True)
            top.setFont(0, font)
            for o in by_tactic[tac]:
                item = QTreeWidgetItem([o.technique, o.name, ", ".join(map(str, o.pids)),
                                        str(o.score)])
                item.setFont(0, mono_font())
                item.setData(0, Qt.ItemDataRole.UserRole, o.pids[0] if o.pids else None)
                for reason in o.reasons[:20]:
                    child = QTreeWidgetItem(["", reason, "", ""])
                    child.setToolTip(1, reason)
                    item.addChild(child)
                top.addChild(item)
            self.attack.addTopLevelItem(top)
            top.setExpanded(True)
        self.tabs.setTabText(self.tab_attack, f"ATT&&CK ({len(techniques)})" if techniques
                             else "ATT&&CK")

    def _fill_baseline(self, case: LoadedCase):
        self.baseline_tree.clear()
        d, snap = case.snapshot.baseline_diff, case.snapshot
        entry = case.manifest.get("baseline") or {}
        if d is None:
            text = ("Not compared with a baseline. A baseline is a fingerprint of known-clean "
                    "machines like this one; compared with it, new programs, DLLs, services, "
                    "autostart entries and ports stand out, and signals the clean machines "
                    "raise too are discounted. Tools → Create baseline from this case… "
                    "(on a clean image), then Tools → Compare with baseline….")
            if entry.get("error"):
                text = f"The baseline could not be loaded: {entry['error']}"
            self.baseline_note.setText(text)
            self.baseline_tree.hide()
            self.tabs.setTabText(self.tab_baseline, "Baseline")
            return
        self.baseline_tree.show()
        text = f"Compared with {entry.get('path')}: {snap.baseline.summary()}."
        if d.os_mismatch:
            text += f"\n\nWARNING: {d.os_mismatch}"
        self.baseline_note.setText(text)

        def group(title, rows):
            top = QTreeWidgetItem([f"{title} ({len(rows)})", "", ""])
            font = top.font(0)
            font.setBold(True)
            top.setFont(0, font)
            for what, pid, details in rows[:500]:
                item = QTreeWidgetItem([what, str(pid) if pid else "", details])
                item.setToolTip(2, details)
                item.setData(0, Qt.ItemDataRole.UserRole, pid or None)
                top.addChild(item)
            self.baseline_tree.addTopLevelItem(top)
            top.setExpanded(len(rows) <= 30)

        group("New programs", [(name, pid, path) for pid, name, path in d.new_processes])
        group("New parent/child pairs", [(name, pid, f"started by {parent}")
                                         for pid, name, parent in d.new_parents])
        group("New DLLs in familiar programs", [
            (snap.processes[pid].name, pid, dll)
            for pid, dlls in d.new_modules.items() for dll in dlls])
        group("New or changed services", [
            (name, None, prog + (" (program changed)" if changed else ""))
            for name, prog, changed in d.new_services])
        group("New autostart entries", [(a.name, None, f"{a.data}  ({a.key})")
                                        for a in d.new_autostarts])
        group("New listening ports", [(owner, pid, f"{proto} {port}")
                                      for pid, owner, proto, port in d.new_listeners])
        group("New scheduled tasks", [
            (t.name, None, t.command or f"trigger: {t.trigger or 'unknown'}"
             + (f", created {t.created}" if t.created else "")) for t in d.new_tasks])
        self.tabs.setTabText(self.tab_baseline, f"Baseline ({d.total} new)")

    def _attack_activated(self, item, _column):
        pid = item.data(0, Qt.ItemDataRole.UserRole)
        if pid is not None:
            self.select_pid(pid)

    def _fill_plugins(self, plugins: list[dict]):
        self.plugins.setRowCount(len(plugins))
        for r, pl in enumerate(plugins):
            status = QTableWidgetItem("ok" if pl["ok"] else "failed")
            status.setForeground(severity_color("low" if pl["ok"] else "critical"))
            values = [QTableWidgetItem(pl["name"]), status, QTableWidgetItem(str(pl["rows"])),
                      QTableWidgetItem(f"{pl['duration_s']:.1f}s"),
                      QTableWidgetItem(pl.get("error") or "")]
            values[0].setFont(mono_font())
            for c, item in enumerate(values):
                self.plugins.setItem(r, c, item)

    # --- selection ---------------------------------------------------------------------
    def current_pid(self) -> int | None:
        index = self.table.currentIndex()
        if not index.isValid():
            return None
        return index.data(FINDING_ROLE).process.pid

    def select_pid(self, pid: int, switch_tab: bool = True) -> bool:
        row = self.model.row_for_pid(pid)
        if row is None:
            return False
        source = self.model.index(row, 0)
        index = self.proxy.mapFromSource(source)
        if not index.isValid():  # filtered out: clear filters so it can be shown
            self.search.clear()
            for btn in self.sev_buttons.values():
                btn.setChecked(False)
            self.show_clean.setChecked(True)
            index = self.proxy.mapFromSource(source)
        if switch_tab:
            self.tabs.setCurrentIndex(0)
        self.table.selectionModel().setCurrentIndex(
            index, QItemSelectionModel.SelectionFlag.ClearAndSelect
            | QItemSelectionModel.SelectionFlag.Rows)
        self.table.scrollTo(index)
        return True

    def _select_first(self):
        if self.proxy.rowCount() > 0:
            self.table.selectionModel().setCurrentIndex(
                self.proxy.index(0, 0), QItemSelectionModel.SelectionFlag.ClearAndSelect
                | QItemSelectionModel.SelectionFlag.Rows)
        else:
            self.detail.clear()

    def _row_changed(self, current, _previous):
        if not current.isValid() or self.case is None:
            self.detail.clear()
            return
        finding = current.data(FINDING_ROLE)
        self.detail.show_process(self.case, finding)
        self.status_message.emit(f"{finding.process.name} (PID {finding.process.pid}): "
                                 f"score {finding.score}")

    def _severity_toggled(self, button: SeverityButton, on: bool):
        if on:
            for other in self.sev_buttons.values():
                if other is not button:
                    other.blockSignals(True)
                    other.setChecked(False)
                    other.blockSignals(False)
            self.proxy.set_severity(button.sev)
        elif not any(b.isChecked() for b in self.sev_buttons.values()):
            self.proxy.set_severity(None)
        self._update_empty()

    def _update_empty(self, *args):
        self.empty_note.setVisible(self.case is not None and self.proxy.rowCount() == 0)

    def focus_search(self):
        self.tabs.setCurrentIndex(0)
        self.search.setFocus()
        self.search.selectAll()
