"""Typed console commands and scheduled tasks."""

import importlib.util
import json
import struct
from pathlib import Path

import pytest

from memtriage import baseline, compare, stix
from memtriage.cli import main
from memtriage.pipeline import load_case, run_analysis, set_baseline
from memtriage.report import build_report
from memtriage.volrunner import DEFAULT_PLUGINS, PLUGIN_DIR

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL, extract_level=None)
    return tmp_path / "case"


def system(loaded, rule_id):
    return [sf for sf in loaded.scores.system if sf.id == rule_id]


# --- the Volatility plugin's Windows 7 reader ----------------------------------------------

def _plugin():
    spec = importlib.util.spec_from_file_location(
        "memtriage_cmdhistory", PLUGIN_DIR / "memtriage_cmdhistory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeLayer:
    """Sparse memory: unwritten bytes read as zero, like Volatility with pad=True."""

    def __init__(self):
        self.mem = {}

    def write(self, addr, data):
        for i, b in enumerate(data):
            self.mem[addr + i] = b

    def read(self, addr, size, pad=False):
        return bytes(self.mem.get(addr + i, 0) for i in range(size))


def history(psize, popup_ok=True, maxh=50, commands=("dir", "net user x y /add")):
    mod = _plugin()
    lay = mod._LAYOUT[psize]
    fmt = "<Q" if psize == 8 else "<I"
    layer, base = FakeLayer(), 0x10000
    popup = base + lay["popup"]

    def ptr(addr, value):
        layer.write(addr, struct.pack(fmt, value))

    ptr(base + lay["application"], 0x20000)
    layer.write(0x20000, "cmd.exe".encode("utf-16-le") + b"\0\0")
    layer.write(base + lay["count"], struct.pack("<HhhhH", len(commands),
                                                 len(commands) - 1, len(commands) - 1, 0,
                                                 maxh))
    ptr(base + lay["handle"], 0x5C)
    ptr(popup, popup)                                        # empty list: Flink = itself
    ptr(popup + psize, popup if popup_ok else 0x1234)        # ... and Blink = itself
    for i, text in enumerate(commands):
        addr = 0x30000 + i * 0x100
        ptr(base + lay["bucket"] + i * psize, addr)
        data = text.encode("utf-16-le")
        layer.write(addr, struct.pack("<H", len(data)) + data)
    buf = layer.read(base, 0x200)
    return mod.CmdHistory._history_at(layer, base, buf, 0, psize, {50})


@pytest.mark.parametrize("psize", [8, 4])
def test_win7_history_reader(psize):
    app, commands = history(psize)
    assert app == "cmd.exe"
    assert commands == [(0, "dir"), (1, "net user x y /add")]


def test_win7_history_reader_rejects_inconsistent_structures():
    assert history(8, popup_ok=False) is None                # popup list doesn't link back
    assert history(8, maxh=40) is None                       # not a known history size
    assert history(4, commands=()) == ("cmd.exe", [])        # valid but empty: no rows


def test_plugin_is_run_with_plugin_dir():
    spec = next(s for s in DEFAULT_PLUGINS if s.key == "cmdhistory")
    assert spec.memtriage_plugin and (PLUGIN_DIR / "memtriage_cmdhistory.py").is_file()
    assert any(s.key == "schtasks" for s in DEFAULT_PLUGINS)


# --- parsing and scoring -----------------------------------------------------------------

def test_parsed(case):
    snap = load_case(case).snapshot
    assert [c.command for c in snap.commands] == [
        "whoami", "net user support Passw0rd! /add", "vssadmin delete shadows /all /quiet"]
    assert {c.application for c in snap.commands} == {"cmd.exe"}
    tasks = {t.name: t for t in snap.tasks}
    assert set(tasks) == {"ScheduledDefrag", "OneDriveSync"}
    assert tasks["OneDriveSync"].trigger == "Logon; Time"   # two rows merged
    assert tasks["ScheduledDefrag"].command.endswith("defrag.exe -c")
    plugins = {p["key"]: p for p in load_case(case).plugin_results}
    assert "-p" in plugins["cmdhistory"]["command"]


def test_typed_commands_scored(case):
    loaded = load_case(case)
    found = {sf.evidence["command"]: sf for sf in system(loaded, "console_command")}
    assert set(found) == {"net user support Passw0rd! /add",
                          "vssadmin delete shadows /all /quiet"}  # not "whoami"
    add = found["net user support Passw0rd! /add"]
    assert add.evidence["matched"] == ["local account created"]
    assert add.attack == ["T1059.003", "T1136.001"] and add.pids == [3100]
    assert found["vssadmin delete shadows /all /quiet"].attack == ["T1059.003", "T1490"]


def test_suspicious_task(case):
    loaded = load_case(case)
    tasks = system(loaded, "suspicious_task")
    assert [sf.evidence["task"] for sf in tasks] == ["OneDriveSync"]   # not defrag
    assert "user-writable folder" in tasks[0].reason and tasks[0].attack == ["T1053.005"]


def test_not_collected_is_not_checked(case):
    manifest = json.loads((case / "manifest.json").read_text())
    for p in manifest["plugins"]:
        if p["key"] in ("cmdhistory", "schtasks"):
            p["ok"] = False
    (case / "manifest.json").write_text(json.dumps(manifest))
    loaded = load_case(case)
    assert loaded.scores.skipped_rules["console_command"] == ["cmdhistory"]
    assert loaded.scores.skipped_rules["suspicious_task"] == ["schtasks"]


# --- baseline, comparison, exports --------------------------------------------------------

def test_baseline_new_task(case, tmp_path):
    data = baseline.create([case]).to_dict()
    assert set(data["tasks"]) == {"scheduleddefrag", "onedrivesync"}
    data["tasks"].pop("scheduleddefrag")
    data["tasks"].pop("onedrivesync")
    (tmp_path / "b.json").write_text(json.dumps(data))
    set_baseline(case, tmp_path / "b.json")
    loaded = load_case(case)
    assert [t.name for t in loaded.snapshot.baseline_diff.new_tasks] == [
        "ScheduledDefrag", "OneDriveSync"]
    new = system(loaded, "baseline_new_task")
    assert [sf.evidence["task"] for sf in new] == ["ScheduledDefrag"]  # other one: flagged
    flagged = system(loaded, "suspicious_task")[0]
    assert flagged.reason.endswith("[not in the baseline]")


def test_old_baseline_without_tasks(case, tmp_path):
    data = baseline.create([case]).to_dict()
    data.pop("tasks")                                         # made by memtriage < 0.11
    (tmp_path / "b.json").write_text(json.dumps(data))
    set_baseline(case, tmp_path / "b.json")
    assert not load_case(case).snapshot.baseline_diff.new_tasks


def test_compare(case, tmp_path):
    import shutil
    other = tmp_path / "other"
    shutil.copytree(case, other)
    rows = json.loads((other / "raw" / "cmdhistory.json").read_text())
    (other / "raw" / "cmdhistory.json").write_text(json.dumps(rows[:2]))
    c = compare.compare_cases(case, other)
    shared = {(i.kind, i.value) for i in c.shared}
    assert ("task", "OneDriveSync") in shared
    assert ("command", "net user support Passw0rd! /add") in shared
    gone = next(i for i in c.indicators if i.value.startswith("vssadmin"))
    assert gone.where_a and not gone.where_b
    assert c.commands.a == ["cmd.exe: vssadmin delete shadows /all /quiet"]
    assert not c.tasks.a and not c.tasks.b


def test_stix_indicators(case):
    from stix2patterns.validator import run_validator
    bundle = stix.build_bundle(load_case(case))
    inds = {i["name"]: i for i in bundle["objects"] if i["type"] == "indicator"}
    task = inds["Scheduled task: OneDriveSync"]
    assert "TaskCache\\\\Tree\\\\OneDriveSync" in task["pattern"]
    typed = inds["Typed command: net user support Passw0rd! /add"]
    assert typed["pattern"].startswith("[process:command_line = ")
    for ind in (task, typed):
        assert run_validator(ind["pattern"]) == []


def test_report_and_cli(case, capsys):
    html = build_report(load_case(case))
    assert "Typed commands (3)" in html and "vssadmin delete shadows" in html
    assert "Scheduled tasks" in html and "OneDriveSync" in html
    assert main(["commands", str(case)]) == 0
    out = capsys.readouterr().out
    assert "Typed commands: 3" in out and "<-- local account created" in out
    assert "OneDriveSync" in out and "ScheduledDefrag" in out


def test_app_tab(qtbot, case, tmp_path):
    from PySide6.QtCore import QSettings

    from memtriage.gui.main_window import MainWindow
    w = MainWindow(QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat))
    qtbot.addWidget(w)
    assert w.open_case(case)
    view = w.view
    assert view.tabs.tabText(view.tab_commands) == "Commands && tasks (3 typed)"
    texts = {view.commands.item(r, 3).text(): view.commands.item(r, 4).text()
             for r in range(view.commands.rowCount())}
    assert texts["whoami"] == "" and texts["net user support Passw0rd! /add"]
    tasks = {view.tasks.item(r, 0).text(): view.tasks.item(r, 6).text()
             for r in range(view.tasks.rowCount())}
    assert tasks["ScheduledDefrag"] == "" and "Scheduled task" in tasks["OneDriveSync"]
