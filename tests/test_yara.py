"""YARA scanning of extracted files."""

from pathlib import Path

import pytest

from memtriage.cli import main
from memtriage.pipeline import analyze_files, load_case, run_analysis
from memtriage.yarascan import _snippet, load_rules, scan

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
# fakevol writes executables as b"MZ\x90\x00exe of <pid>" + zeros
CUSTOM = '''
rule Test_PowerShell_Exe {
    meta: description = "test rule" score = 75 family = "TestFamily"
    strings: $a = "exe of 4242"
    condition: $a
}
rule Test_No_Score {
    strings: $a = "exe of 900"
    condition: $a
}
'''


@pytest.fixture
def rules_dir(tmp_path):
    d = tmp_path / "rules"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "custom.yar").write_text(CUSTOM)
    (d / "broken.yara").write_text("rule broken { condition: nope( }")
    (d / "externals.yar").write_text(
        'rule Uses_Filename { condition: filename matches /\\.dmp$/ and uint16(0) == 0x5A4D }')
    return d


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL)
    return tmp_path / "case"


def test_starter_rules_compile():
    rs = load_rules()
    assert rs.count == 4 and not rs.errors and rs.fingerprint


def test_broken_rule_file_is_skipped_and_reported(rules_dir):
    rs = load_rules([rules_dir], include_bundled=False)
    assert rs.count == 3                                        # custom (2) + externals (1)
    assert list(rs.errors) == [str(rules_dir / "broken.yara")]


def test_scan_records_strings_and_externals(rules_dir):
    rs = load_rules([rules_dir], include_bundled=False)
    hits = {m["rule"]: m for m in scan(rs, b"MZ\x90\x00exe of 4242" + b"\0" * 8, "dumps/x.dmp")}
    assert set(hits) == {"Test_PowerShell_Exe", "Uses_Filename"}
    assert hits["Test_PowerShell_Exe"]["meta"]["score"] == 75
    assert hits["Test_PowerShell_Exe"]["strings"] == [
        {"id": "$a", "offset": 4, "data": "exe of 4242"}]


@pytest.mark.parametrize("data,shown", [
    (b"hello", "hello"), ("hi there".encode("utf-16-le"), "hi there  (UTF-16)"),
    (b"\x90\x90\xcc", "90 90 cc")])
def test_snippet(data, shown):
    assert _snippet(data) == shown


def test_matches_become_weighted_signals(case, rules_dir):
    analyze_files(case, None, yara_dirs=[rules_dir])
    loaded = load_case(case)
    assert loaded.snapshot.plugin_ok["yara"] is True
    sigs = {(f.process.pid, s.evidence["rule"]): s for f in loaded.scores.findings
            for s in f.signals if s.id == "yara_match"}
    ps = sigs[(4242, "Test_PowerShell_Exe")]
    assert ps.weight == 30                                      # score 75 * 0.4
    assert "Test_PowerShell_Exe [TestFamily]" in ps.reason and "test rule" in ps.reason
    assert ps.evidence["strings"][0]["data"] == "exe of 4242"
    # default weight; not tripled for lsass: a rule's own score already says how serious
    assert sigs[(900, "Test_No_Score")].weight == 30
    # one signal per rule even when it matches several files of the same process
    assert len(sigs[(4242, "Uses_Filename")].evidence["files"]) == 2


def test_starter_rules_find_nothing_in_clean_test_data(case):
    analyze_files(case, None)                                   # bundled rules only
    loaded = load_case(case)
    assert not any(s.id == "yara_match" for f in loaded.scores.findings for s in f.signals)
    manifest_yara = loaded.manifest["file_analysis"]["yara"]
    assert manifest_yara["rules"] == 4 and manifest_yara["ok"]


def test_cli_files_with_yara(case, rules_dir, capsys):
    assert main(["files", str(case), "--yara", str(rules_dir)]) == 0
    out = capsys.readouterr()
    assert "YARA: 7 rule(s) from 3 file(s)." in out.out         # 4 starter + 3 custom
    assert "skipped" in out.err and "broken.yara" in out.err
    assert "YARA rule Test_PowerShell_Exe" in out.out
