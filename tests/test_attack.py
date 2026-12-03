"""MITRE ATT&CK mapping and Navigator layer export."""

import json
from pathlib import Path

import pytest

from memtriage import attack
from memtriage.cli import main
from memtriage.pipeline import load_case, run_analysis
from memtriage.scoring import RULES, load_config

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
SYSTEM_IDS = {"autostart_run_key", "baseline_new_autostart", "baseline_new_service",
              "console_command", "suspicious_task", "baseline_new_task"}


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL, extract_level=None)
    return tmp_path / "case"


def signals(loaded, pid):
    return {s.id: s for f in loaded.scores.findings if f.process.pid == pid for s in f.signals}


def test_every_mapped_technique_is_known():
    for rule, techs in attack.RULES.items():
        assert rule in RULES or rule in SYSTEM_IDS, rule
        assert all(t in attack.TECHNIQUES for t in techs), rule
    for rule, labels in attack.DETAIL.items():
        for techs in labels.values():
            assert all(t in attack.TECHNIQUES for t in techs), rule
    for tid, (_name, tactics) in attack.TECHNIQUES.items():
        assert tactics and all(t in attack.TACTIC_ORDER for t in tactics), tid


def test_detail_labels_match_bundled_config():
    rules = load_config()["rules"]
    assert set(attack.DETAIL["file_capabilities"]) == set(rules["file_capabilities"]["groups"])
    assert set(attack.DETAIL["file_iocs"]) == set(rules["file_iocs"]["patterns"])
    assert set(attack.DETAIL["suspicious_cmdline"]) == set(
        rules["suspicious_cmdline"]["patterns"])


def test_signals_carry_techniques(case):
    loaded = load_case(case)
    ps = signals(loaded, 4242)
    assert ps["injected_pe"].attack == ["T1055", "T1620"]
    assert ps["unlinked_module"].attack == ["T1055.001"]
    cmd = ps["suspicious_cmdline"].attack                      # per matched pattern
    assert "T1059.001" in cmd and "T1564.003" in cmd and "T1059" not in cmd
    fake = signals(loaded, 5555)
    assert fake["name_lookalike"].attack == ["T1036.005"]
    assert fake["hidden_process"].attack == ["T1014"]
    saved = json.loads((case / "findings.json").read_text())
    assert any(s["attack"] for f in saved["findings"] for s in f["signals"])


def test_techniques_for_fallbacks_and_override():
    assert attack.techniques_for("suspicious_cmdline", {"matched": ["my own label"]}) == [
        "T1059"]
    assert attack.techniques_for("yara_match", {}) == []
    assert attack.techniques_for("injected_pe", {}, {"attack": ["T1620"]}) == ["T1620"]
    assert attack.techniques_for("injected_pe", {}, {"attack": []}) == []
    tor = {"connections": [{"label": "Tor SOCKS proxy"}]}
    msf = {"connections": [{"label": "Metasploit default handler"}]}
    assert attack.techniques_for("suspicious_port", tor) == ["T1090.003"]
    assert attack.techniques_for("suspicious_port", msf) == ["T1571"]


def test_yaml_override(case, tmp_path):
    cfg = tmp_path / "my.yaml"
    cfg.write_text("rules:\n  injected_pe:\n    attack: [T1620]\n")
    from memtriage.scoring import load_config as lc
    loaded = load_case(case, lc(cfg))
    assert signals(loaded, 4242)["injected_pe"].attack == ["T1620"]


def test_navigator_layer(case):
    loaded = load_case(case)
    layer = attack.navigator_layer(loaded.scores, "memtriage: test")
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id["T1055"]["score"] == 90 and by_id["T1055"]["showSubtechniques"]
    assert "powershell.exe (4242)" in by_id["T1055.001"]["comment"]
    assert "T1036" in by_id and by_id["T1036"]["showSubtechniques"]  # parent of .005
    obs = attack.observed(loaded.scores)
    tactics = [attack.TACTIC_ORDER.index(o.tactics[0]) for o in obs]
    assert tactics == sorted(tactics)


def test_cli_attack(case, tmp_path, capsys):
    out = tmp_path / "layer.json"
    assert main(["attack", str(case), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "T1055.001" in text and "Dynamic-link Library Injection" in text
    assert json.loads(out.read_text())["techniques"]
    assert main(["score", str(case)]) == 0
    assert "[T1055, T1620]" in capsys.readouterr().out


def test_report_lists_techniques(case):
    from memtriage.report import build_report
    html = build_report(load_case(case))
    assert "MITRE ATT&amp;CK techniques" in html and "Process Hollowing" in html
    assert "Dynamic-link Library Injection" in html
