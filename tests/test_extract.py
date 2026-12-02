"""Extracting process executables so the malware itself can be kept and quarantined."""

import json
from pathlib import Path

import pytest

from memtriage.cli import main
from memtriage.pipeline import extract_executables, load_case, run_analysis
from memtriage.quarantine import dumped_regions, quarantine_process, restore_process

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def image(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    return img


def test_analysis_extracts_critical_and_high_by_default(tmp_path, image):
    started, done = [], []
    outcome = run_analysis(image, tmp_path / "case", vol=FAKEVOL,
                           on_extract_start=started.append,
                           on_extract=lambda pids, res: done.append((pids, res.ok)))
    # 5555 (critical, but hidden from pslist) and 4242 critical, 900 high: Volatility can
    # only dump what pslist reaches, so 5555 yields no file.
    assert started == [[5555, 4242, 900]] and done == [([5555, 4242, 900], True)]
    exes = {e.pid: e for e in outcome.loaded.snapshot.executables}
    assert set(exes) == {4242, 900}
    assert exes[4242].dump_file == "dumps/4242.powershell.exe.0x400000.dmp"
    assert exes[4242].base == 0x400000
    assert (tmp_path / "case" / exes[4242].dump_file).read_bytes().startswith(b"MZ")
    manifest = json.loads((tmp_path / "case" / "manifest.json").read_text())
    assert manifest["extractions"][0]["pids"] == [5555, 4242, 900]


def test_extraction_can_be_turned_off(tmp_path, image):
    outcome = run_analysis(image, tmp_path / "case", vol=FAKEVOL, extract_level=None)
    assert outcome.loaded.snapshot.executables == [] and outcome.extraction is None


def test_later_extraction_adds_to_earlier_ones(tmp_path, image):
    run_analysis(image, tmp_path / "case", vol=FAKEVOL)
    result = extract_executables(tmp_path / "case", [612])  # vol remembered in manifest
    assert result.ok
    pids = {e.pid for e in load_case(tmp_path / "case").snapshot.executables}
    assert pids == {4242, 900, 612}


def test_quarantine_covers_executable_and_regions(tmp_path, image):
    case = tmp_path / "case"
    run_analysis(image, case, vol=FAKEVOL)
    snap = load_case(case).snapshot
    assert dumped_regions(case, snap, 4242) == (2, 0)  # executable + injected region
    done = quarantine_process(case, snap, 4242, reason="test")
    assert {Path(e.original).name for e in done} == {
        "4242.powershell.exe.0x400000.dmp", "pid.4242.vad.0x1f0000-0x1fffff.dmp"}
    assert done[0].start == 0x400000  # executable listed first, at its image base
    snap = load_case(case).snapshot   # re-parse keeps the quarantined executable tracked
    assert [e.pid for e in snap.executables_for(4242)] == [4242]
    assert dumped_regions(case, snap, 4242) == (0, 2)
    restore_process(case, snap, 4242)
    assert (case / "dumps" / "4242.powershell.exe.0x400000.dmp").is_file()


def test_cli_analyze_and_extract(tmp_path, image, capsys):
    case = tmp_path / "case"
    assert main(["analyze", str(image), "-o", str(case), "--vol", FAKEVOL,
                 "--extract", "none"]) == 0
    out = capsys.readouterr().out
    assert "Extracted" not in out
    assert main(["extract", str(case), "--pid", "612", "--vol", FAKEVOL]) == 0
    out = capsys.readouterr().out
    assert "extracted    PID 612" in out and "memtriage quarantine" in out and "--pid 612" in out


def test_cli_analyze_reports_extraction(tmp_path, image, capsys):
    main(["analyze", str(image), "-o", str(tmp_path / "c"), "--vol", FAKEVOL])
    out = capsys.readouterr().out
    assert "Extracted 2 executable(s)" in out
    assert "3 extracted file(s) from critical/high processes" in out
