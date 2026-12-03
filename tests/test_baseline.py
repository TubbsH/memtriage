"""Baseline diff: comparing a case with known-clean images."""

import json
from pathlib import Path

import pytest

from memtriage import baseline
from memtriage.cli import main
from memtriage.pipeline import load_case, run_analysis, set_baseline

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL, extract_level=None)
    return tmp_path / "case"


def make_baseline(case, tmp_path, edit=None) -> Path:
    """A baseline of the case itself, optionally edited to lack things."""
    data = baseline.create([case]).to_dict()
    if edit:
        edit(data)
    out = tmp_path / "base.json"
    out.write_text(json.dumps(data))
    return out


def signals(loaded, pid):
    return {s.id: s for f in loaded.scores.findings if f.process.pid == pid for s in f.signals}


@pytest.mark.parametrize("raw,expected", [
    ("C:\\Windows\\System32\\svchost.exe", "\\windows\\system32\\svchost.exe"),
    ("\\Device\\HarddiskVolume2\\Windows\\explorer.exe", "\\windows\\explorer.exe"),
    ("%SystemRoot%\\system32\\svchost.exe", "\\windows\\system32\\svchost.exe"),
    ("\\SystemRoot\\System32\\drivers\\x.sys", "\\windows\\system32\\drivers\\x.sys"),
    ("system32\\DRIVERS\\x.sys", "\\windows\\system32\\drivers\\x.sys"),
    ("C:\\Users\\Alice\\AppData\\Local\\a.exe", "\\users\\*\\appdata\\local\\a.exe"),
    ('"C:\\Program Files\\A\\a.exe"', "\\program files\\a\\a.exe"),
    (None, ""),
])
def test_norm(raw, expected):
    assert baseline.norm(raw) == expected


def test_self_comparison_finds_nothing_new(case, tmp_path):
    set_baseline(case, make_baseline(case, tmp_path))
    loaded = load_case(case)
    d = loaded.snapshot.baseline_diff
    assert d.total == 0 and d.os_mismatch is None
    assert not any(s.id.startswith("new_") for f in loaded.scores.findings
                   for s in f.signals)
    assert not any(sf.id.startswith("baseline_") for sf in loaded.scores.system)


def test_known_signals_are_discounted_not_hidden(case, tmp_path):
    before = signals(load_case(case), 4242)["injected_pe"].weight
    set_baseline(case, make_baseline(case, tmp_path))
    s = signals(load_case(case), 4242)["injected_pe"]
    assert s.weight == round(before * 0.25)
    assert "also on the baseline machines" in s.reason
    assert s.evidence["pre_baseline_weight"] == before


def test_new_program_module_listener(case, tmp_path):
    def edit(data):
        data["processes"].pop("powershell.exe")                   # never ran there
        data["listeners"] = []
        data["signals"] = []
    set_baseline(case, make_baseline(case, tmp_path, edit))
    loaded = load_case(case)
    ps = signals(loaded, 4242)
    assert ps["new_program"].weight == 10
    assert "never ran on the baseline machines" in ps["new_program"].reason
    assert ps["injected_pe"].weight == 35                         # not discounted now
    d = loaded.snapshot.baseline_diff
    assert any(pid == 4242 for pid, _n, _p in d.new_processes)
    assert 4242 not in d.new_modules  # a new program's DLLs aren't listed again
    # listeners only below the dynamic range count
    assert all(port < baseline.DYNAMIC_PORTS_FROM for *_x, port in d.new_listeners)


def test_new_dll_in_familiar_program(case, tmp_path):
    def edit(data):
        data["modules"]["powershell.exe"] = [
            m for m in data["modules"]["powershell.exe"] if not m.endswith("evil.dll")]
        data["signals"] = []
    set_baseline(case, make_baseline(case, tmp_path, edit))
    loaded = load_case(case)
    new = loaded.snapshot.baseline_diff.new_modules
    assert list(new) == [4242] and new[4242][0].endswith("\\evil.dll")
    s = signals(loaded, 4242)["new_module"]
    assert s.weight == 10 and "evil.dll" in s.reason


def test_moved_program_and_new_services(case, tmp_path):
    def edit(data):
        data["processes"]["powershell.exe"] = ["\\somewhere\\else\\powershell.exe"]
        data["services"] = {}
        data["autostarts"] = []
    set_baseline(case, make_baseline(case, tmp_path, edit))
    loaded = load_case(case)
    reason = signals(loaded, 4242)["new_program"].reason
    assert "but only from \\somewhere\\else\\powershell.exe" in reason
    ids = [sf.id for sf in loaded.scores.system]
    if loaded.snapshot.services:
        assert "baseline_new_service" in ids or any(
            "[not in the baseline]" in sf.reason for sf in loaded.scores.system)


def test_os_mismatch_warns(case, tmp_path):
    def edit(data):
        data["os"] = {"NtMajorVersion": "6", "NtMinorVersion": "1", "Is64Bit": "False"}
    set_baseline(case, make_baseline(case, tmp_path, edit))
    d = load_case(case).snapshot.baseline_diff
    assert d.os_mismatch and "Windows NT 6.1" in d.os_mismatch   # fixture is NT 10.0 x64


def test_missing_baseline_is_not_checked(case, tmp_path):
    path = make_baseline(case, tmp_path)
    set_baseline(case, path)
    path.unlink()
    loaded = load_case(case)
    assert loaded.snapshot.baseline_diff is None
    assert "new_program" in loaded.scores.skipped_rules           # asked for, but failed


def test_bad_baseline_file_rejected(case, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"hello": 1}')
    with pytest.raises(ValueError):
        set_baseline(case, bad)
    assert "baseline" not in json.loads((case / "manifest.json").read_text())


def test_case_folder_as_baseline_and_clear(case):
    set_baseline(case, case)
    assert load_case(case).snapshot.baseline_diff.total == 0
    set_baseline(case, None)
    loaded = load_case(case)
    assert loaded.snapshot.baseline_diff is None
    assert "new_program" not in loaded.scores.skipped_rules      # opt-in: not a gap


def test_cli(case, tmp_path, capsys):
    out = tmp_path / "b.json"
    assert main(["baseline", "create", str(case), "-o", str(out)]) == 0
    assert "Baseline written" in capsys.readouterr().out
    data = json.loads(out.read_text())
    data["processes"].pop("powershell.exe")
    out.write_text(json.dumps(data))
    assert main(["baseline", "set", str(case), str(out)]) == 0
    text = capsys.readouterr().out
    assert "New programs: 1" in text and "powershell.exe (PID 4242)" in text
    assert "Compared with baseline" in text and "new_program" not in text  # reasons shown
    assert main(["baseline", "show", str(case)]) == 0
    assert "New programs: 1" in capsys.readouterr().out
    assert main(["baseline", "clear", str(case)]) == 0
    assert main(["baseline", "show", str(case)]) == 1


def test_cli_bad_baseline(case, tmp_path):
    with pytest.raises(SystemExit):
        main(["baseline", "set", str(case), str(tmp_path / "nope.json")])


def test_report_section(case, tmp_path):
    from memtriage.report import build_report

    def edit(data):
        data["processes"].pop("powershell.exe")
    set_baseline(case, make_baseline(case, tmp_path, edit))
    html = build_report(load_case(case))
    assert "Compared with baseline" in html and "powershell.exe (PID 4242)" in html
