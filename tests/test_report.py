"""Case report: contents, escaping of hostile memory text, PDF output, CLI and app."""

import json
from pathlib import Path

import pytest

from memtriage.cli import main
from memtriage.pipeline import load_case, run_analysis
from memtriage.quarantine import delete_file, quarantine_file
from memtriage.report import build_report

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
HOSTILE = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'&'


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL)
    return tmp_path / "case"


def test_report_sections_and_facts(case):
    exe = "dumps/4242.powershell.exe.0x400000.dmp"
    quarantine_file(case, exe, pid=4242, process="powershell.exe")
    delete_file(case, "dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp", pid=4242)
    loaded = load_case(case)
    html = build_report(loaded, analyst="A. Analyst")
    for heading in ("Summary", "Ranked findings", "Why it scored", "Extracted files",
                    "Indicators", "Evidence handling"):
        assert heading in html
    assert "3 of 7 processes</b> were flagged" in html
    assert "Analyst: A. Analyst" in html
    sha = next(f.sha256 for f in loaded.snapshot.files if f.file == exe)
    assert sha in html                                    # fingerprint listed
    assert "quarantined" in html and "deleted (fingerprint kept)" in html
    assert "185.220.101.4:443" in html                    # outside IP in indicators
    assert "Not checked:" in html and "process_ghosting" in html
    assert "<script" not in html.lower()                  # the report itself has no scripts
    assert "default-src 'none'" in html


def test_clean_processes_only_with_all(case):
    loaded = load_case(case)
    assert "smss.exe" not in build_report(loaded)
    assert "smss.exe" in build_report(loaded, include_clean=True)


def test_hostile_memory_text_is_escaped(case):
    raw = case / "raw" / "cmdline.json"
    rows = json.loads(raw.read_text())
    rows[2]["Args"] = "powershell -enc AAAAAAAAAA " + HOSTILE
    raw.write_text(json.dumps(rows))
    raw = case / "raw" / "pslist.json"
    rows = json.loads(raw.read_text())
    rows[-1]["ImageFileName"] = HOSTILE[:30]
    raw.write_text(json.dumps(rows))
    html = build_report(load_case(case))
    assert "<script>alert" not in html and "<img src=x" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(2)&gt;" in html     # shown as text, never as a tag


def test_cli_report_html_and_pdf(case, tmp_path, capsys):
    assert main(["report", str(case)]) == 0
    assert (case / "report.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    pytest.importorskip("PySide6")
    out = tmp_path / "r.pdf"
    assert main(["report", str(case), "-o", str(out)]) == 0
    assert out.read_bytes()[:5] == b"%PDF-" and out.stat().st_size > 5000
    assert "Wrote" in capsys.readouterr().out
