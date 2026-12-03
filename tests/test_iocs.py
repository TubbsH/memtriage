"""Indicator sweep: checking cases against STIX bundles and text lists."""

import json
import shutil
from pathlib import Path

import pytest

from memtriage import iocs, stix
from memtriage.cli import main
from memtriage.iocs import Check, parse_pattern
from memtriage.pipeline import load_case, run_analysis, set_iocs
from memtriage.report import build_report

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL, extract_level=None)
    return tmp_path / "case"


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def signals(loaded, pid, rule="ioc_match"):
    return [s for f in loaded.scores.findings if f.process.pid == pid for s in f.signals
            if s.id == rule]


# --- STIX patterns --------------------------------------------------------------------------

def test_simple_pattern():
    assert parse_pattern("[file:hashes.'SHA-256' = 'AbC']") == [
        [Check("file", "hashes.sha-256", "=", "AbC")]]
    assert parse_pattern("[ipv4-addr:value = '1.2.3.4']") == [
        [Check("ipv4-addr", "value", "=", "1.2.3.4")]]


def test_and_or_and_escapes():
    groups = parse_pattern(r"[windows-registry-key:key = 'HKEY_CURRENT_USER\\Run' AND "
                           r"windows-registry-key:values[*].name = 'it''s']".replace("''",
                                                                                      "\\'"))
    assert groups == [[Check("windows-registry-key", "key", "=", "HKEY_CURRENT_USER\\Run"),
                       Check("windows-registry-key", "values[*].name", "=", "it's")]]
    assert len(parse_pattern("[mutex:name = 'a' OR mutex:name = 'b']")) == 2
    assert len(parse_pattern("[mutex:name = 'a'] OR [mutex:name = 'b']")) == 2
    both = parse_pattern("[mutex:name = 'a'] AND [file:name = 'x.exe']")
    assert both == [[Check("mutex", "name", "=", "a"), Check("file", "name", "=", "x.exe")]]


def test_unsupported_patterns():
    assert parse_pattern("[file:name != 'x']") is None
    assert parse_pattern("[file:size > 5]") is None
    assert parse_pattern("not a pattern") is None


def test_text_list_detection(tmp_path):
    p = write(tmp_path, "l.txt", "\n".join([
        "# comment", "",
        "a" * 64, "b" * 40, "c" * 32,                     # sha256, sha1, md5-or-imphash
        "185.220.101.0/24", "2001:db8::1",
        "hxxp://evil[.]example/x", "evil[.]example",
        "upd.exe", "mutex:Global\\Evil", "cmdline:whoami /all",
        "just some words",                                # not recognizable
    ]))
    ind = iocs.load([p])
    kinds = [g[0][0].obj + ":" + g[0][0].path for g in (i.groups for i in ind.indicators)]
    assert kinds == ["file:hashes.sha-256", "file:hashes.sha-1", "file:hashes.md5",
                     "ipv4-addr:value", "ipv6-addr:value", "url:value", "domain-name:value",
                     "file:name", "mutex:name", "process:command_line"]
    assert len(ind.indicators[2].groups) == 2             # md5 or imphash
    assert ind.indicators[5].groups[0][0].value == "http://evil[.]example/x"
    assert ind.indicators[6].groups[0][0].value == "evil.example"
    assert ind.unsupported == 1 and "1 not checkable" in ind.summary()


def test_bad_lists(tmp_path):
    with pytest.raises(ValueError, match="isn't valid"):
        iocs.load([write(tmp_path, "a.json", "{nope")])
    with pytest.raises(ValueError, match="no STIX indicator"):
        iocs.load([write(tmp_path, "b.json", '{"type": "bundle", "objects": []}')])


# --- matching a case --------------------------------------------------------------------------

def test_own_stix_export_matches_a_copy(case, tmp_path):
    out, _bundle = stix.write_bundle(load_case(case), tmp_path / "ind.json", min_score=40)
    other = tmp_path / "other"
    shutil.copytree(case, other)
    set_iocs(other, [out])
    loaded = load_case(other)
    assert loaded.snapshot.plugin_ok["iocs"]
    ps = signals(loaded, 4242)
    assert any("185.220.101.4" in s.reason for s in ps)
    assert all(s.weight == 40 and s.evidence["source"].endswith("ind.json") for s in ps)
    system = [sf for sf in loaded.scores.system if sf.id == "ioc_match"]
    assert any("Typed command" in sf.reason for sf in system)          # typed commands
    assert any("Scheduled task: OneDriveSync" in sf.reason for sf in system)
    assert "ioc_match" not in loaded.scores.skipped_rules


def test_text_list_matches(case, tmp_path):
    snap = load_case(case).snapshot
    md5 = snap.files[0].md5
    lines = [
        "185.220.101.0/24",                                # CIDR: powershell's connection
        "mutex:PSReadlineHistoryFileMutex", md5, "scvhost.exe",
        "regkey:HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "cmdline:NET USER support Passw0rd! /add",         # typed command, any case/spacing
        "10.9.9.9", "nothere.exe"]
    lst = write(tmp_path, "l.txt", "\n".join(lines))
    set_iocs(case, [lst])
    loaded = load_case(case)
    reasons = " | ".join(s.reason for s in signals(loaded, 4242))
    assert "185.220.101.4" in reasons and "PSReadlineHistoryFileMutex" in reasons
    assert md5 in reasons
    assert signals(loaded, 5555)                           # program name
    system = " | ".join(sf.reason for sf in loaded.scores.system if sf.id == "ioc_match")
    assert "Run value 'VBoxTray'" in system and "net user support" in system
    assert len({h.indicator.id for h in loaded.snapshot.ioc_hits}) == 6


def test_md5_of_files_analyzed_before_it_was_recorded(case, tmp_path):
    analysis = next((case / "analysis").glob("*.json"))
    data = json.loads(analysis.read_text())
    md5 = data.pop("md5")
    data.pop("sha1")
    analysis.write_text(json.dumps(data))
    set_iocs(case, [write(tmp_path, "l.txt", f"md5:{md5}\n")])
    assert signals(load_case(case), 4242)


def test_missing_list_is_not_checked(case, tmp_path):
    lst = write(tmp_path, "l.txt", "185.220.101.4\n")
    set_iocs(case, [lst])
    lst.unlink()
    loaded = load_case(case)
    assert loaded.scores.skipped_rules["ioc_match"] == ["iocs"]  # asked for, but failed
    assert "l.txt" in loaded.manifest["iocs"]["error"]          # says which list
    set_iocs(case, None)
    assert "ioc_match" not in load_case(case).scores.skipped_rules   # opt-in, not asked


# --- CLI, report, app ---------------------------------------------------------------------------

def test_cli(case, tmp_path, capsys):
    lst = write(tmp_path, "l.txt", "185.220.101.4\nmutex:PSReadlineHistoryFileMutex\n")
    assert main(["iocs", "add", str(case), str(lst)]) == 0
    out = capsys.readouterr().out
    assert "2 indicator(s) matched" in out and "185.220.101.4  [l.txt]" in out
    assert main(["iocs", "show", str(case)]) == 0
    assert "l.txt" in capsys.readouterr().out
    assert "Known indicators" in build_report(load_case(case))
    assert main(["iocs", "clear", str(case)]) == 0
    assert main(["iocs", "show", str(case)]) == 1
    with pytest.raises(SystemExit):
        main(["iocs", "add", str(case), str(tmp_path / "missing.txt")])


def test_sweep(case, tmp_path, capsys):
    other = tmp_path / "other"
    shutil.copytree(case, other)
    (other / "raw" / "netscan.json").write_text("[]")
    lst = write(tmp_path, "l.txt", "185.220.101.4\n")
    out = tmp_path / "sweep.json"
    assert main(["sweep", str(lst), "--cases", str(case), str(other),
                 str(tmp_path / "nocase"), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "1 of 2 case(s) match" in text and "skipped" in text
    data = json.loads(out.read_text())
    assert [c["matched"] for c in data["cases"]] == [1, 0]
    assert not (case / "manifest.json").read_text().count('"iocs"')   # read-only


def test_app(qtbot, case, tmp_path, monkeypatch):
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QFileDialog, QMessageBox

    from memtriage.gui.main_window import MainWindow
    w = MainWindow(QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat))
    qtbot.addWidget(w)
    assert w.open_case(case)
    lst = write(tmp_path, "l.txt", "185.220.101.4\n")
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", lambda *a, **k: ([str(lst)], ""))
    shown = []
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: shown.append(a[2]))
    w.choose_iocs()
    assert "1 matched in 1 process(es)" in shown[0]
    assert signals(w.case, 4242)
    w.clear_iocs()
    assert not signals(w.case, 4242)
