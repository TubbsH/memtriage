"""Desktop app tests. They run headless (QT_QPA_PLATFORM=offscreen, set in conftest)."""

import csv
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
pytest.importorskip("pytestqt")

from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QFileDialog

from memtriage.gui.analysis import AnalysisRequest, AnalyzeDialog, ProgressDialog
from memtriage.gui.findings_model import FindingsFilter, FindingsModel
from memtriage.gui.main_window import MainWindow
from memtriage.pipeline import load_case, run_analysis
from memtriage.scoring import load_config
from memtriage.volrunner import DEFAULT_PLUGINS

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def image(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    return img


@pytest.fixture
def case_root(tmp_path, image):
    run_analysis(image, tmp_path / "case", vol=FAKEVOL, extract_level=None)
    return tmp_path / "case"


@pytest.fixture
def window(qtbot, tmp_path):
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    w = MainWindow(settings)
    qtbot.addWidget(w)
    return w


@pytest.fixture
def opened(window, case_root):
    assert window.open_case(case_root)
    return window


def visible_pids(view):
    return [view.proxy.index(r, 0).data(Qt.ItemDataRole.UserRole + 2).process.pid
            for r in range(view.proxy.rowCount())]


# --- model -----------------------------------------------------------------------------

def test_filter_hides_clean_and_filters(case_root):
    loaded = load_case(case_root)
    model = FindingsModel(loaded.scores.findings, loaded.config)
    proxy = FindingsFilter()
    proxy.setSourceModel(model)
    assert model.rowCount() == 7 and proxy.rowCount() == 3  # only flagged by default
    proxy.set_show_clean(True)
    assert proxy.rowCount() == 7
    proxy.set_severity("critical")
    assert proxy.rowCount() == 2
    proxy.set_text("encoded")
    assert proxy.rowCount() == 1


# --- main window -----------------------------------------------------------------------

def test_start_page_then_case(window, case_root):
    assert window.stack.currentWidget() is window.start
    assert window.open_case(case_root)
    assert window.stack.currentWidget() is window.view
    assert window.windowTitle() == "mem.raw — memtriage"
    assert window.start.recent.count() == 1  # remembered


def test_open_non_case_warns(window, tmp_path, monkeypatch):
    warned = []
    monkeypatch.setattr("memtriage.gui.main_window.QMessageBox.warning",
                        lambda *a, **k: warned.append(a))
    assert not window.open_case(tmp_path)
    assert warned


def test_top_finding_selected_with_reasons(opened):
    view = opened.view
    assert visible_pids(view) == [5555, 4242, 900]
    d = view.detail
    assert d.title.text() == "scvhost.exe   PID 5555"
    assert d.score_label.text() == "100" and d.badge.text() == "CRITICAL"
    assert d.signals.topLevelItemCount() == 4
    assert "Not checked" in view.skipped.text() and not view.skipped.isHidden()


def test_detail_tabs_for_powershell(opened):
    view = opened.view
    assert view.select_pid(4242)
    d = view.detail
    assert d.tabs.tabText(d.tab_memory) == "Memory (1)"
    assert "4d 5a 90 00" in d.hex.toPlainText()
    assert "pid.4242" in d.hex_note.text()
    assert d.modules.rowCount() == 1 and "evil.dll" in d.modules.item(0, 5).text()
    assert d.modules.item(0, 0).text() == "outside Windows, in no list"
    assert d.network.item(0, 2).text() == "185.220.101.4:443"
    assert "-enc" in d.facts["cmdline"].text()
    assert 'href="3120"' in d.lineage.text()  # parent chain links to explorer
    # the hidden scvhost.exe (seen only by psscan) was started by this powershell
    assert d.children.count() == 1 and "scvhost.exe" in d.children.item(0).text()


def test_multiplier_shown_for_lsass(opened):
    opened.view.select_pid(900)
    item = opened.view.detail.signals.topLevelItem(0)
    assert item.text(0) == "+45  (15×3)"
    assert "Region was not dumped" in opened.view.detail.hex_note.text()


def test_selecting_hidden_clean_process_clears_filters(opened):
    view = opened.view
    view.sev_buttons["critical"].setChecked(True)
    assert visible_pids(view) == [5555, 4242]
    assert view.select_pid(612)  # smss: clean, so normally hidden
    assert view.show_clean.isChecked() and view.detail.title.text().startswith("smss.exe")


def test_navigate_to_parent(opened):
    opened.view.select_pid(4242)
    opened.view.detail.navigate.emit(3120)
    assert opened.view.current_pid() == 3120


def test_process_tree(opened):
    tree = opened.view.tree
    pids = {}

    def walk(item, depth):
        pids[int(item.text(1))] = depth
        for i in range(item.childCount()):
            walk(item.child(i), depth + 1)

    for i in range(tree.topLevelItemCount()):
        walk(tree.topLevelItem(i), 0)
    assert pids[3120] == 0 and pids[4242] == 1  # powershell nested under explorer
    assert len(pids) == 7


def test_memory_text_is_never_rendered_as_html(window, case_root):
    """Names and command lines come from a hostile memory image."""
    import json
    raw = case_root / "raw" / "pslist.json"
    rows = json.loads(raw.read_text())
    rows[-1]["ImageFileName"] = "<b>x</b><img src=a>"
    raw.write_text(json.dumps(rows))
    window.open_case(case_root)
    window.view.select_pid(4242)
    d = window.view.detail
    assert d.title.textFormat() == Qt.TextFormat.PlainText
    assert d.title.text().startswith("<b>x</b><img src=a>")
    window.view.select_pid(5555)  # child of 4242: its lineage shows the hostile name
    assert "&lt;b&gt;x&lt;/b&gt;&lt;img src=a&gt;" in d.lineage.text()
    assert "<img" not in d.lineage.text()


def test_rescore_with_config(opened, tmp_path, monkeypatch):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("rules:\n  suspicious_cmdline: {enabled: false}\n")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a, **k: (str(cfg), ""))
    opened.rescore_with_config()
    opened.view.select_pid(4242)
    rules = {opened.view.detail.signals.topLevelItem(i).text(2)
             for i in range(opened.view.detail.signals.topLevelItemCount())}
    assert "suspicious_cmdline" not in rules
    assert "c.yaml" in opened.case_info.text()


def test_export_csv(opened, tmp_path, monkeypatch):
    out = tmp_path / "f.csv"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    opened.export_csv()
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert rows[0]["process"] == "scvhost.exe" and rows[0]["score"] == "100"
    assert {r["pid"] for r in rows} >= {"5555", "4242", "612"}  # clean ones included


def test_close_case(opened):
    opened.close_case()
    assert opened.stack.currentWidget() is opened.start
    assert opened.windowTitle() == "memtriage"


# --- analysis dialogs ------------------------------------------------------------------

def test_analyze_dialog_suggests_case_folder(qtbot, image):
    dialog = AnalyzeDialog(image=image)
    qtbot.addWidget(dialog)
    assert dialog.case_edit.text() == str(image.with_name("mem_memtriage"))
    assert dialog.plugin_list.count() == len(DEFAULT_PLUGINS)
    assert dialog.start_btn.isEnabled()


def test_progress_dialog_runs_analysis(qtbot, image, tmp_path):
    request = AnalysisRequest(image=image, case_root=tmp_path / "c", plugins=list(DEFAULT_PLUGINS),
                              vol=FAKEVOL, config=load_config())
    dialog = ProgressDialog(request)
    qtbot.addWidget(dialog)
    qtbot.waitUntil(lambda: dialog.outcome is not None, timeout=60000)
    assert dialog.outcome.loaded is not None
    assert dialog.bar.value() == len(DEFAULT_PLUGINS) + 1  # plugins + extraction step
    texts = [dialog.list.item(i).text() for i in range(dialog.list.count())]
    assert texts[1].startswith("✓  windows.pslist") and "6 rows" in texts[1]
    assert any(t.startswith("✗  windows.malware.processghosting") for t in texts)
    assert sum(t.startswith("✗") for t in texts) == 1             # the only failure
    # 5555 is hidden from the active list, so only 4242 and 900 can be dumped
    assert texts[-1].startswith("✓  Extracted executables (2 of 3 processes reachable)")


def test_progress_dialog_cancel(qtbot, image, tmp_path):
    from memtriage.volrunner import PluginSpec
    request = AnalysisRequest(image=image, case_root=tmp_path / "c",
                              plugins=[DEFAULT_PLUGINS[1], PluginSpec("windows.slow", "slow")],
                              vol=FAKEVOL, config=load_config())
    dialog = ProgressDialog(request)
    qtbot.addWidget(dialog)
    qtbot.waitUntil(lambda: "slow" in dialog.status.text(), timeout=30000)
    dialog.cancel_btn.click()
    qtbot.waitUntil(lambda: dialog.outcome is not None, timeout=15000)
    assert dialog.outcome.cancelled
    assert dialog.cancel_btn.text() == "Close"


# --- quarantine ------------------------------------------------------------------------

def yes(monkeypatch):
    from PySide6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.StandardButton.Yes)


def test_quarantine_button_flow(opened, monkeypatch):
    view = opened.view
    view.select_pid(4242)
    d = view.detail
    assert not d.q_button.isHidden() and d.r_button.isHidden()
    assert "raw, not quarantined" in d.q_status.text()

    yes(monkeypatch)
    d.q_button.click()
    view.select_pid(4242)
    assert d.q_button.isHidden() and not d.r_button.isHidden()
    assert d.q_status.text() == "Quarantined: 1 file"
    assert "[quarantined]" in d.regions.item(0).text()
    assert "decoded in memory only" in d.hex_note.text()
    assert "4d 5a 90 00" in d.hex.toPlainText()  # still viewable
    row = view.model.row_for_pid(4242)
    assert "quarantined" in view.model.index(row, 2).data()

    d.r_button.click()
    view.select_pid(4242)
    assert not d.q_button.isHidden() and d.r_button.isHidden()


def test_quarantine_declined_changes_nothing(opened, monkeypatch, case_root):
    from PySide6.QtWidgets import QMessageBox
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.No)
    opened.quarantine_pids([4242])
    assert (case_root / "dumps" / "pid.4242.vad.0x1f0000-0x1fffff.dmp").is_file()


def test_offer_after_analysis(opened, monkeypatch, case_root):
    from PySide6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: asked.append(self.text()) or 0)
    monkeypatch.setattr(QMessageBox, "clickedButton", lambda self: next(
        b for b in self.buttons() if b.text() == "Keep as is"))
    opened.offer_quarantine()
    assert asked and "1 critical/high process left 1 extracted file" in asked[0]
    assert (case_root / "dumps" / "pid.4242.vad.0x1f0000-0x1fffff.dmp").is_file()  # kept

    monkeypatch.setattr(QMessageBox, "clickedButton", lambda self: next(
        b for b in self.buttons() if b.text() == "Quarantine them"))
    opened.offer_quarantine()
    assert not (case_root / "dumps" / "pid.4242.vad.0x1f0000-0x1fffff.dmp").exists()
    asked.clear()
    opened.offer_quarantine()  # nothing raw left: no prompt
    assert asked == []


# --- executable extraction -------------------------------------------------------------

def test_extract_button_flow(opened, monkeypatch, case_root):
    from PySide6.QtWidgets import QMessageBox
    view = opened.view
    view.select_pid(4242)
    d = view.detail
    assert not d.x_button.isHidden()  # fixture case was analyzed without extraction
    offered = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: offered.append(self.text()) or 0)
    monkeypatch.setattr(QMessageBox, "clickedButton", lambda self: next(
        b for b in self.buttons() if b.text() == "Keep as is"))
    d.x_button.click()

    view.select_pid(4242)
    assert d.x_button.isHidden()
    assert offered and "1 process left 2 extracted files" in offered[0]
    first = d.regions.item(0).text()
    assert "process executable" in first and first.startswith("0x400000")
    d.regions.setCurrentRow(0)
    assert "First" in d.hex_note.text() and "4242.powershell.exe.0x400000.dmp" in d.hex_note.text()
    assert d.tabs.tabText(d.tab_memory) == "Memory (2)"
    assert (case_root / "dumps" / "4242.powershell.exe.0x400000.dmp").is_file()  # kept


def test_system_has_no_extract_button(opened):
    opened.view.select_pid(4)
    assert opened.view.detail.x_button.isHidden()


# --- packaged-build self test ----------------------------------------------------------

def test_self_test_mode(tmp_path, case_root):
    import json as _json

    from memtriage.gui import app as gui_app
    report = tmp_path / "r.json"  # extraction reuses the Volatility the case was made with
    assert gui_app.main(["--self-test", str(case_root), str(report), "4242"]) == 0
    data = _json.loads(report.read_text())
    assert data["opened"] and data["extract"]["ok"]
    assert data["top_title"] == "scvhost.exe   PID 5555"
    assert data["icon_sizes"] >= 4


# --- Code tab and Ghidra (fake worker, no JVM) -----------------------------------------

def test_code_tab_with_ghidra(opened, monkeypatch, tmp_path):
    import sys as _sys
    fake = str(Path(__file__).parent / "fakeghidra.py")
    monkeypatch.setattr("memtriage.ghidra.worker_command",
                        lambda job: [_sys.executable, fake, str(job)])
    monkeypatch.setattr(type(opened), "ghidra_dir", lambda self: tmp_path)
    opened.view.detail.ghidra_available = True

    opened.view.select_pid(4242)
    code = opened.view.detail.code
    # analysis always reads imports and strings of what it extracted; Ghidra is extra
    assert code.empty.isHidden() and code.file_box.count() == 1
    assert code.ghidra_note.text() == "Not analyzed with Ghidra yet."
    assert code.ghidra_btn.isEnabled()

    opened.ghidra_pids([4242])                        # Ghidra (fake), in the background
    opened.view.select_pid(4242)

    d = opened.view.detail
    assert d.tabs.tabText(d.tab_code).startswith("Code (1)") and "✓" in d.tabs.tabText(d.tab_code)
    assert code.file_box.count() == 1 and "Ghidra" in code.file_box.itemText(0)
    assert "3 functions" in code.ghidra_note.text()
    assert code.callers.topLevelItem(0).text(0) == "createservicea"
    assert "CreateServiceA" in code.c_code.toPlainText()
    assert code.c_code.isReadOnly()


def test_ghidra_missing_is_explained(opened, monkeypatch):
    from PySide6.QtWidgets import QMessageBox
    shown = []
    monkeypatch.setattr(type(opened), "ghidra_dir", lambda self: None)
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: shown.append(a[2]))
    opened.ghidra_pids([4242])
    assert shown and "Ghidra was not found" in shown[0]


# --- delete ----------------------------------------------------------------------------

def test_delete_flow(opened, monkeypatch, case_root):
    from PySide6.QtWidgets import QMessageBox
    view = opened.view
    view.select_pid(4242)
    d = view.detail
    assert not d.d_button.isHidden()

    # Declining (the default button is Cancel) changes nothing
    monkeypatch.setattr(QMessageBox, "exec", lambda self: 0)
    monkeypatch.setattr(QMessageBox, "clickedButton", lambda self: self.defaultButton())
    d.d_button.click()
    assert (case_root / "dumps" / "pid.4242.vad.0x1f0000-0x1fffff.dmp").exists()

    monkeypatch.setattr(QMessageBox, "clickedButton", lambda self: next(
        b for b in self.buttons() if b.text() == "Delete permanently"))
    d.d_button.click()
    view.select_pid(4242)
    assert not (case_root / "dumps" / "pid.4242.vad.0x1f0000-0x1fffff.dmp").exists()
    assert "1 file deleted (fingerprints kept)" in d.q_status.text()
    assert d.d_button.isHidden() and d.q_button.isHidden()
    assert "Region was not dumped" in d.hex_note.text()      # falls back to Volatility's bytes
    assert "deleted" in d.code.file_box.itemText(0)            # analysis still shown


# --- report export ---------------------------------------------------------------------

@pytest.mark.parametrize("name,kind", [("r.html", "HTML report (*.html)"),
                                       ("r.pdf", "PDF report (*.pdf)")])
def test_export_report(opened, monkeypatch, tmp_path, name, kind):
    from PySide6.QtWidgets import QMessageBox
    out = tmp_path / name
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), kind))
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.StandardButton.No)  # don't open it
    opened.export_report()
    data = out.read_bytes()
    assert data.startswith(b"%PDF-") if name.endswith(".pdf") else b"Ranked findings" in data


# --- YARA ------------------------------------------------------------------------------

def test_yara_tab_after_rescan(opened, monkeypatch, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yar").write_text('rule Region_MZ { meta: score = 50 strings: $mz = { 4D 5A 90 00 } '
                                 'condition: $mz at 0 }')
    monkeypatch.setattr(type(opened), "yara_dirs", lambda self: [str(rules)])
    opened.rescan_files()
    assert "YARA rule(s): 1 match(es)" in opened.statusBar().currentMessage()
    opened.view.select_pid(4242)
    code = opened.view.detail.code
    assert code.tabs.tabText(code.tab_yara) == "YARA (1)"
    top = code.yara.topLevelItem(0)
    assert top.text(0) == "Region_MZ  (score 50)"
    assert top.child(0).text(1) == "0x0" and top.child(0).text(2) == "4d 5a 90 00"
    reasons = [opened.view.detail.signals.topLevelItem(i).text(2)
               for i in range(opened.view.detail.signals.topLevelItemCount())]
    assert "yara_match" in reasons


# --- timeline export and CSV safety ----------------------------------------------------

def test_export_timeline(opened, monkeypatch, tmp_path):
    from PySide6.QtWidgets import QMessageBox
    out = tmp_path / "t.jsonl"
    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        lambda *a, **k: (str(out), "Timesketch JSONL (*.jsonl)"))
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.No)
    opened.export_timeline()
    import json as _json
    rows = [_json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert rows and all("datetime" in r and "timestamp_desc" in r for r in rows)
    assert "Wrote" in opened.statusBar().currentMessage()


def test_findings_csv_neutralizes_formulas(window, case_root, monkeypatch, tmp_path):
    import json as _json
    raw = case_root / "raw" / "pslist.json"
    rows = _json.loads(raw.read_text())
    rows[-1]["ImageFileName"] = "=HYPERLINK(1)"
    raw.write_text(_json.dumps(rows))
    window.open_case(case_root)
    out = tmp_path / "f.csv"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    window.export_csv()
    assert "'=HYPERLINK(1)" in out.read_text(encoding="utf-8")
    assert ",=HYPERLINK" not in out.read_text(encoding="utf-8")


# --- fingerprint lookups ---------------------------------------------------------------

def test_lookup_flow(opened, monkeypatch):
    from PySide6.QtWidgets import QMessageBox
    from test_lookup import FakeIntel

    from memtriage import lookup

    opened.rescan_files()
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("MALWAREBAZAAR_API_KEY", raising=False)
    monkeypatch.delenv("ABUSECH_API_KEY", raising=False)
    # no keys yet: the key dialog opens; cancelling it sends nothing
    monkeypatch.setattr(type(opened), "edit_lookup_keys", lambda self: False)
    intel = FakeIntel()
    monkeypatch.setattr(lookup, "http_transport", intel)
    opened.lookup_pids([4242])
    assert not intel.calls

    opened.settings.setValue("lookup_key_malwarebazaar", "mb-test")
    asked = []
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: asked.append(a[2])
                        or QMessageBox.StandardButton.No)
    opened.lookup_pids([4242])
    assert "No file contents are sent" in asked[0] and "MalwareBazaar" in asked[0]
    assert not intel.calls                                      # declined

    exe = opened.case.snapshot.files_for(4242)[0]
    intel.mb = {exe.sha256}
    yes(monkeypatch)
    opened.lookup_pids([4242])
    assert intel.calls and "1 of" in opened.statusBar().currentMessage()
    opened.view.select_pid(4242)
    code = opened.view.detail.code
    idx = next(i for i in range(code.file_box.count())
               if exe.file.rsplit("/", 1)[-1] in code.file_box.itemText(i))
    code.file_box.setCurrentIndex(idx)
    assert code.tabs.tabText(code.tab_reputation) == "Reputation (known)"
    assert "known malware sample, signature WannaCry" in code.reputation.toPlainText()
    reasons = [opened.view.detail.signals.topLevelItem(i).text(2)
               for i in range(opened.view.detail.signals.topLevelItemCount())]
    assert "reputation" in reasons


# --- MITRE ATT&CK ----------------------------------------------------------------------

def test_attack_tab_and_layer_export(opened, monkeypatch, tmp_path):
    import json

    view = opened.view
    assert view.tabs.tabText(view.tab_attack).startswith("ATT&&CK (")
    tactics = [view.attack.topLevelItem(i).text(0) for i in range(view.attack.topLevelItemCount())]
    assert tactics[0] == "Defense Evasion" or "Execution" in tactics
    found = None
    for i in range(view.attack.topLevelItemCount()):
        top = view.attack.topLevelItem(i)
        for j in range(top.childCount()):
            if top.child(j).text(0) == "T1014":
                found = top.child(j)
    assert found is not None and found.text(1) == "Rootkit"
    view._attack_activated(found, 0)                           # opens the hidden process
    assert view.current_pid() == 5555

    view.select_pid(4242)
    cols = [opened.view.detail.signals.topLevelItem(i).text(3)
            for i in range(opened.view.detail.signals.topLevelItemCount())]
    assert "T1055, T1620" in cols

    out = tmp_path / "layer.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    opened.export_attack_layer()
    assert json.loads(out.read_text())["domain"] == "enterprise-attack"


def test_export_stix(opened, monkeypatch, tmp_path):
    import json

    from PySide6.QtWidgets import QInputDialog

    out = tmp_path / "ind.json"
    monkeypatch.setattr(QInputDialog, "getItem",
                        lambda *a, **k: ("TLP:GREEN (your community)", True))
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    opened.export_stix()
    bundle = json.loads(out.read_text())
    assert bundle["type"] == "bundle"
    assert any(o["type"] == "marking-definition" and o["definition"] == {"tlp": "green"}
               for o in bundle["objects"])
    assert "TLP:GREEN" in opened.statusBar().currentMessage()


# --- baseline diff ---------------------------------------------------------------------

def test_baseline_flow(opened, monkeypatch, tmp_path):
    import json

    from PySide6.QtWidgets import QMessageBox

    view = opened.view
    assert view.tabs.tabText(view.tab_baseline) == "Baseline"
    assert "Not compared with a baseline" in view.baseline_note.text()

    out = tmp_path / "clean.baseline.json"
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.StandardButton.Yes)  # "has findings"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    opened.create_baseline()
    data = json.loads(out.read_text())
    data["processes"].pop("powershell.exe")
    out.write_text(json.dumps(data))

    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *a, **k: (str(out), ""))
    opened.choose_baseline()
    assert view.tabs.tabText(view.tab_baseline) == "Baseline (1 new)"
    assert view.tabs.currentIndex() == view.tab_baseline
    top = view.baseline_tree.topLevelItem(0)
    assert top.text(0) == "New programs (1)" and top.child(0).text(0) == "powershell.exe"
    view._attack_activated(top.child(0), 0)                     # opens the process
    assert view.current_pid() == 4242

    opened.clear_baseline()
    assert view.tabs.tabText(view.tab_baseline) == "Baseline"


# --- case comparison -------------------------------------------------------------------

def test_compare_with_case(opened, monkeypatch, tmp_path):
    import shutil

    from PySide6.QtWidgets import QMessageBox

    other = tmp_path / "other"
    shutil.copytree(opened.case.root, other)
    shown = []
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: shown.append(a[2]))
    opened.compare_with_case(opened.case.root)               # itself: refused
    assert shown and "open case" in shown[0]

    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *a, **k: str(other))
    opened.compare_with_case()
    assert "Compared with other" in opened.statusBar().currentMessage()
    d = opened.compare_dialog
    assert d.isVisible() and "other" in d.windowTitle()
    shared, findings = d.tree.topLevelItem(0), d.tree.topLevelItem(1)
    assert shared.text(0).startswith("Shared indicators (") and shared.childCount() > 0
    assert findings.text(0) == "Findings by process name (3)"
    row = next(findings.child(i) for i in range(findings.childCount())
               if findings.child(i).text(0).startswith("powershell.exe"))
    d._activated(row, 0)                                      # opens the process in A
    assert opened.view.current_pid() == 4242

    out = tmp_path / "cmp.html"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    d.save_html()
    assert "Comparison:" in out.read_text(encoding="utf-8")
