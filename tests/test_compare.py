"""Case comparison: two cases side by side."""

import json
import shutil
from pathlib import Path

import pytest

from memtriage import compare
from memtriage.cli import main
from memtriage.models import AutostartEntry, Connection, Service
from memtriage.pipeline import load_case, run_analysis
from memtriage.scoring import score_snapshot

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def cases(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "a", vol=FAKEVOL, extract_level=None)
    shutil.copytree(tmp_path / "a", tmp_path / "b")
    return tmp_path / "a", tmp_path / "b"


def rescore(loaded):
    loaded.scores = score_snapshot(loaded.snapshot, loaded.config)
    return loaded


def test_same_case_twice(cases):
    c = compare.compare_cases(*cases)
    assert c.os_mismatch is None and not c.notes
    assert {r.change for r in c.findings} == {"same"}
    assert {r.name for r in c.findings} == {"scvhost.exe", "powershell.exe", "lsass.exe"}
    shared = {(i.kind, i.value) for i in c.shared}
    assert ("ip", "185.220.101.4") in shared                  # powershell's outside IP
    assert ("mutex", "PSReadlineHistoryFileMutex") in shared
    assert ("ip", "172.20.1.1") not in shared                 # private, not an indicator
    assert all(i.shared for i in c.indicators)
    for ch in (c.programs, c.services, c.autostarts, c.listeners):
        assert not ch.a and not ch.b


def test_new_gone_and_system_changes(cases):
    a, b = (load_case(p, write=False) for p in cases)
    snap = b.snapshot
    snap.processes.pop(4242)                                  # cleaned up on B
    snap.connections = [c for c in snap.connections if c.pid != 4242]
    snap.mutexes = []
    snap.services.append(Service("EvilSvc", None, "SERVICE_RUNNING", "SERVICE_AUTO_START",
                                 None, "C:\\Users\\bob\\AppData\\evil.exe", None, None))
    snap.autostarts.append(AutostartEntry(
        "\\REGISTRY\\USER\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "upd",
        "C:\\Users\\bob\\AppData\\evil.exe", user_hive=True))
    snap.connections.append(Connection("TCPv4", "0.0.0.0", 4444, "0.0.0.0", 0, "LISTENING",
                                       900, "lsass.exe"))
    c = compare.compare(a, rescore(b), label_a="before", label_b="after")
    rows = {r.name: r for r in c.findings}
    assert rows["powershell.exe"].change == "gone" and rows["powershell.exe"].score_b is None
    assert rows["scvhost.exe"].change == "same"
    assert "\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe" in c.programs.a \
        or any("powershell" in p for p in c.programs.a)
    assert any(s.startswith("EvilSvc: \\users\\*\\appdata\\evil.exe") for s in c.services.b)
    assert any(s.startswith("upd: ") for s in c.autostarts.b)
    assert c.listeners.b == ["lsass.exe: TCPv4 4444"]
    assert ("ip", "185.220.101.4") not in {(i.kind, i.value) for i in c.shared}
    ip = next(i for i in c.indicators if i.value == "185.220.101.4")
    assert ip.where_a == ["powershell.exe (PID 4242)"] and not ip.where_b
    # the suspicious service and Run value start the same program: one indicator of B
    auto = [i for i in c.indicators if i.kind == "autostart" and "evil" in i.value]
    assert len(auto) == 1 and not auto[0].where_a
    assert auto[0].where_b == ["service 'EvilSvc'", "Run value 'upd'"]
    assert "1 gone finding(s)" in c.summary()


def test_new_finding_and_unknown_service_program(cases):
    a, b = (load_case(p, write=False) for p in cases)
    a.snapshot.processes.pop(5555)
    for s in a.snapshot.services:
        s.binary = s.binary_registry = None                   # not recorded in A's memory
    c = compare.compare(rescore(a), b)
    row = next(r for r in c.findings if r.name == "scvhost.exe")
    assert row.change == "new" and row.score_a is None and row.score_b == 100
    assert not c.services.a and not c.services.b              # unknown is no difference
    assert c.findings[0].name == "scvhost.exe"                # new findings first


def test_missing_plugin_is_noted_not_diffed(cases):
    a, b = (load_case(p, write=False) for p in cases)
    a.snapshot.plugin_ok["svcscan"] = False
    a.snapshot.services = []
    c = compare.compare(rescore(a), b)
    assert not c.services.b
    assert any("Services not compared" in n for n in c.notes)
    assert any("suspicious_service" in n for n in c.notes)   # rule not checked in A


def test_os_mismatch(cases):
    a_root, b_root = cases
    info = b_root / "raw" / "info.json"
    rows = json.loads(info.read_text())
    for r in rows:
        if r.get("Variable") == "Is64Bit":
            r["Value"] = "False"
    info.write_text(json.dumps(rows))
    c = compare.compare_cases(a_root, b_root)
    assert c.os_mismatch and "32-bit" in c.os_mismatch


def test_baseline_is_ignored(cases, tmp_path):
    from memtriage import baseline
    from memtriage.pipeline import set_baseline
    a_root, b_root = cases
    data = baseline.create([a_root]).to_dict()
    data["processes"].pop("powershell.exe")
    (tmp_path / "base.json").write_text(json.dumps(data))
    set_baseline(b_root, tmp_path / "base.json")             # B would score powershell +10
    c = compare.compare_cases(a_root, b_root)
    assert {r.change for r in c.findings} == {"same"}


def test_html_escapes_and_json(cases, tmp_path):
    a, b = (load_case(p, write=False) for p in cases)
    b.snapshot.processes[5555].name = "<script>x</script>"
    c = compare.compare(a, rescore(b), label_a="<b>A</b>", label_b="B")
    html = compare.build_html(c, a.config)
    assert "<script>x" not in html and "&lt;script&gt;x" in html
    assert "<b>A</b>" not in html and "Content-Security-Policy" in html
    assert "Shared indicators" in html
    data = json.loads(compare.write_json(c, tmp_path / "c.json").read_text())
    assert data["format"] == "memtriage-comparison" and data["a"]["label"] == "<b>A</b>"
    assert {f["change"] for f in data["findings"]} >= {"new", "gone"}


def test_cli(cases, tmp_path, capsys):
    out = tmp_path / "cmp.html"
    assert main(["compare", str(cases[0]), str(cases[1]), "--labels", "host1,host2",
                 "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "A: host1" in text and "B: host2" in text
    assert "Shared indicators (flagged processes in both):" in text
    assert "Outside IP: 185.220.101.4" in text
    assert "Programs: no difference" in text
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    with pytest.raises(SystemExit):
        main(["compare", str(cases[0]), str(cases[1]), "--labels", "one"])
    with pytest.raises(SystemExit):
        main(["compare", str(cases[0]), str(tmp_path / "nope")])
