"""STIX 2.1 indicator export."""

import json
from pathlib import Path

import pytest

from memtriage import stix
from memtriage.cli import main
from memtriage.pipeline import load_case, run_analysis

stix2 = pytest.importorskip("stix2")
validator = pytest.importorskip("stix2patterns.validator")

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL)          # extracts high+ executables
    return tmp_path / "case"


def by_type(bundle, kind):
    return [o for o in bundle["objects"] if o["type"] == kind]


def test_bundle_is_valid_stix(case):
    bundle = stix.build_bundle(load_case(case))
    stix2.parse(json.dumps(bundle), allow_custom=False)       # raises on any schema error
    for ind in by_type(bundle, "indicator"):
        assert validator.run_validator(ind["pattern"]) == [], ind["pattern"]
        assert ind["object_marking_refs"] == [stix.TLP["amber"][0]]
    report = by_type(bundle, "report")[0]
    ids = {o["id"] for o in bundle["objects"]}
    assert set(report["object_refs"]) <= ids
    for rel in by_type(bundle, "relationship"):
        assert rel["source_ref"] in ids and rel["target_ref"] in ids


def test_indicators_from_fixture(case):
    bundle = stix.build_bundle(load_case(case))
    patterns = {i["pattern"] for i in by_type(bundle, "indicator")}
    # outside connection of the PowerShell process
    assert "[ipv4-addr:value = '185.220.101.4']" in patterns
    # lookalike name exported; extracted executables hashed
    assert "[file:name = 'scvhost.exe']" in patterns
    assert any(p.startswith("[file:hashes.'SHA-256' = ") for p in patterns)
    # powershell.exe is a real program name: never an indicator
    assert "[file:name = 'powershell.exe']" not in patterns
    # the fake scvhost's PEB claims svchost.exe: a system name must never be exported
    assert "[file:name = 'svchost.exe']" not in patterns
    techniques = {ap["external_references"][0]["external_id"]
                  for ap in by_type(bundle, "attack-pattern")}
    assert {"T1055", "T1036.005"} <= techniques


def test_min_score_and_tlp(case):
    loaded = load_case(case)
    # no process scores 101; only system findings (a task, typed commands) remain
    names = [i["name"] for i in by_type(stix.build_bundle(loaded, min_score=101),
                                        "indicator")]
    assert names and all(n.startswith(("Scheduled task", "Typed command")) for n in names)
    green = stix.build_bundle(loaded, tlp="green")
    marking = by_type(green, "marking-definition")[0]
    assert marking["definition"] == {"tlp": "green"} and marking["name"] == "TLP:GREEN"
    with pytest.raises(ValueError):
        stix.build_bundle(loaded, tlp="purple")
    # same evidence, same indicator IDs
    again = stix.build_bundle(loaded)
    assert {i["id"] for i in by_type(again, "indicator")} == {
        i["id"] for i in by_type(stix.build_bundle(loaded), "indicator")}


def test_registry_key_and_quoting():
    assert stix.registry_key(
        "\\??\\C:\\Users\\a\\ntuser.dat\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    ) == "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    assert stix.registry_key(
        "\\SystemRoot\\System32\\Config\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    ) == "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    assert stix.registry_key("nonsense") is None
    pattern = "[file:name = " + stix.quote("it's \\ odd.exe") + "]"
    assert validator.run_validator(pattern) == []


def test_malware_family_links(case, tmp_path):
    from memtriage.pipeline import analyze_files
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yar").write_text('rule Fam { meta: family = "TestFam" score = 80 '
                                 'strings: $a = "exe of 4242" condition: $a }')
    analyze_files(case, None, yara_dirs=[rules])
    bundle = stix.build_bundle(load_case(case))
    fam = next(m for m in by_type(bundle, "malware") if m["name"] == "TestFam")
    assert fam["is_family"] is True
    rels = by_type(bundle, "relationship")
    assert any(r["target_ref"] == fam["id"] and r["relationship_type"] == "indicates"
               for r in rels)
    assert any(r["source_ref"] == fam["id"] and r["relationship_type"] == "uses"
               for r in rels)
    stix2.parse(json.dumps(bundle), allow_custom=False)


def test_cli_stix(case, capsys):
    assert main(["stix", str(case), "--tlp", "green"]) == 0
    out = capsys.readouterr().out
    assert "TLP:GREEN" in out and "[ipv4-addr:value = '185.220.101.4']" in out
    bundle = json.loads((case / "indicators.stix.json").read_text())
    stix2.parse(json.dumps(bundle), allow_custom=False)


def test_empty_bundle_is_valid(case):
    bundle = stix.build_bundle(load_case(case), min_score=101)
    stix2.parse(json.dumps(bundle), allow_custom=False)
