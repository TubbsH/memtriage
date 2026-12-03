"""Fingerprint lookups (VirusTotal, MalwareBazaar) with a fake HTTP transport."""

import json
import sys
from pathlib import Path

import pytest

from memtriage import lookup
from memtriage.cli import main
from memtriage.fileinfo import analysis_path, pe_details
from memtriage.pipeline import analyze_files, load_case, lookup_files, run_analysis

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
IMPHASH = "dcac8383cc76738eecb5756694c4aeb2"


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL)
    root = tmp_path / "case"
    analyze_files(root, None)
    return root


def files_of(root, pid):
    return [f for f in load_case(root).snapshot.files if f.pid == pid]


def set_imphash(root, rel, value):
    path = analysis_path(root, rel)
    rec = json.loads(path.read_text())
    rec["imphash"] = value
    path.write_text(json.dumps(rec))


class FakeIntel:
    """Answers like the real APIs. ``bad`` maps sha256 -> VT malicious count; ``mb`` is the
    set of sha256 MalwareBazaar knows; ``families`` maps imphash -> list of signatures."""

    def __init__(self, bad=None, mb=(), families=None, vt_status=None, mb_status=None):
        self.bad, self.mb, self.families = bad or {}, set(mb), families or {}
        self.vt_status, self.mb_status = vt_status, mb_status
        self.calls = []

    def __call__(self, method, url, headers, form):
        self.calls.append((method, url, dict(headers), dict(form or {})))
        if url.startswith("https://www.virustotal.com/"):
            assert headers == {"x-apikey": "vt-test"}
            if self.vt_status:
                return self.vt_status, {"error": {"code": "x"}}
            sha = url.rsplit("/", 1)[-1]
            if sha not in self.bad:
                return 404, {"error": {"code": "NotFoundError"}}
            return 200, {"data": {"attributes": {
                "last_analysis_stats": {"malicious": self.bad[sha], "suspicious": 1,
                                        "undetected": 60, "harmless": 0},
                "popular_threat_classification": {"suggested_threat_label":
                                                  "ransomware.wannacry/wanna"},
                "meaningful_name": "x.exe"}}}
        assert url == lookup.MB_URL and method == "POST"
        assert headers == {"Auth-Key": "mb-test"}
        if self.mb_status:
            return self.mb_status, None
        if form["query"] == "get_info":
            if form["hash"] in self.mb:
                return 200, {"query_status": "ok", "data": [{
                    "sha256_hash": form["hash"], "signature": "WannaCry",
                    "tags": ["exe", "wannacry"], "first_seen": "2017-05-12 07:31:10"}]}
            return 200, {"query_status": "hash_not_found"}
        sigs = self.families.get(form["imphash"])
        if not sigs:
            return 200, {"query_status": "no_results"}
        return 200, {"query_status": "ok", "data": [
            {"sha256_hash": f"{i:064x}", "signature": s} for i, s in enumerate(sigs)]}


KEYS = {"virustotal": "vt-test", "malwarebazaar": "mb-test"}


def test_imphash():
    is_pe, *_rest, imphash = pe_details(b"MZ" + b"\0" * 62)
    assert not is_pe and imphash is None
    if sys.platform == "win32":                                 # python.exe is a real PE
        is_pe, _arch, imports, imphash = pe_details(Path(sys.executable).read_bytes())
        assert is_pe and imports and len(imphash) == 32


def test_lookups_feed_the_reputation_rule(case):
    exe = next(f for f in files_of(case, 4242) if f.kind == "executable")
    set_imphash(case, exe.file, IMPHASH)
    other = files_of(case, 900)[0]
    intel = FakeIntel(bad={exe.sha256: 61, other.sha256: 2}, mb={exe.sha256},
                      families={IMPHASH: ["WannaCry"] * 8 + ["Ransomware"] * 2})
    run = lookup_files(case, KEYS, transport=intel, vt_delay=0)
    assert run.queried > 0 and not run.stopped and not run.errors

    loaded = load_case(case)
    assert loaded.snapshot.plugin_ok["lookups"] is True
    sigs = [s for f in loaded.scores.findings if f.process.pid == 4242 for s in f.signals
            if s.id == "reputation"]
    by = {(s.evidence["provider"], "imphash" in s.evidence): s for s in sigs}
    vt = by[("virustotal", False)]
    assert vt.weight == 40 and "61/" in vt.reason and "wannacry" in vt.reason
    assert by[("malwarebazaar", False)].weight == 40
    imp = by[("malwarebazaar", True)]
    assert imp.weight == 25 and "8 known WannaCry samples" in imp.reason
    low = [s for f in loaded.scores.findings if f.process.pid == 900 for s in f.signals
           if s.id == "reputation"]
    assert [s.weight for s in low] == [15]                     # only 2 engines


def test_each_fingerprint_sent_once_and_only_fingerprints(case):
    intel = FakeIntel()
    lookup_files(case, KEYS, transport=intel, vt_delay=0)
    sent = [c for c in intel.calls if c[0] == "GET"]
    assert len(sent) == len({c[1] for c in sent})              # no duplicate lookups
    for _method, _url, _headers, form in intel.calls:
        assert set(form) <= {"query", "hash", "imphash", "limit"}


def test_unknown_files_and_no_lookups_mean_no_signal(case):
    loaded = load_case(case)
    assert "reputation" not in loaded.scores.skipped_rules     # opt-in: not a "gap"
    lookup_files(case, KEYS, transport=FakeIntel(), vt_delay=0)
    loaded = load_case(case)
    assert "reputation" not in loaded.scores.skipped_rules
    assert not any(s.id == "reputation" for f in loaded.scores.findings for s in f.signals)
    f = files_of(case, 4242)[0]
    assert f.lookups["virustotal"] == {"found": False, "link": lookup.VT_URL.replace(
        "api/v3/files/{}", f"gui/file/{f.sha256}")}
    assert f.lookups["malwarebazaar"] == {"found": False}


def test_generic_or_mixed_imphash_is_ignored(case):
    files = [f for f in files_of(case, 4242)]
    set_imphash(case, files[0].file, "f34d5f2d4577ed6d9ceec516c1f5a744")   # .NET
    set_imphash(case, files[1].file, IMPHASH)
    intel = FakeIntel(families={"f34d5f2d4577ed6d9ceec516c1f5a744": ["AgentTesla"] * 9,
                                IMPHASH: ["A", "B", "C", "D"]})
    lookup_files(case, {"malwarebazaar": "mb-test"}, transport=intel)
    loaded = load_case(case)
    assert not any(s.id == "reputation" for f in loaded.scores.findings for s in f.signals)


def test_rejected_key_stops_that_provider_only(case):
    intel = FakeIntel(vt_status=401, mb={files_of(case, 4242)[0].sha256})
    run = lookup_files(case, KEYS, transport=intel, vt_delay=0)
    assert "virustotal" in run.stopped and "malwarebazaar" not in run.stopped
    assert sum(1 for c in intel.calls if c[0] == "GET") == 1   # gave up after the first
    loaded = load_case(case)
    assert any(s.id == "reputation" for f in loaded.scores.findings for s in f.signals)


def test_rate_limit_and_network_errors(case):
    run = lookup_files(case, {"malwarebazaar": "mb-test"},
                       transport=FakeIntel(mb_status=429))
    assert "malwarebazaar" in run.stopped

    def offline(*_a):
        raise OSError("network unreachable")

    run = lookup_files(case, {"malwarebazaar": "mb-test"}, transport=offline)
    assert run.errors and run.queried == 0


def test_lookups_survive_reanalysis_of_the_same_bytes(case):
    exe = files_of(case, 4242)[0]
    lookup_files(case, KEYS, transport=FakeIntel(bad={exe.sha256: 30}), vt_delay=0)
    analyze_files(case, None)
    again = next(f for f in files_of(case, 4242) if f.file == exe.file)
    assert again.lookups["virustotal"]["malicious"] == 30


def test_cancel_stops_before_sending(case):
    import threading
    ev = threading.Event()
    ev.set()
    intel = FakeIntel()
    run = lookup_files(case, KEYS, transport=intel, cancel=ev)
    assert run.cancelled and not intel.calls


def test_lookup_needs_keys(case):
    with pytest.raises(ValueError):
        lookup_files(case, {})


def test_cli_lookup(case, monkeypatch, capsys):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("MALWAREBAZAAR_API_KEY", raising=False)
    monkeypatch.delenv("ABUSECH_API_KEY", raising=False)
    assert main(["lookup", str(case), "--yes"]) == 2
    assert "no API keys" in capsys.readouterr().err

    exe = files_of(case, 4242)[0]
    intel = FakeIntel(mb={exe.sha256})
    monkeypatch.setattr(lookup, "http_transport", intel)
    monkeypatch.setenv("MALWAREBAZAAR_API_KEY", "mb-test")
    assert main(["lookup", str(case), "--yes", "--pid", "4242"]) == 0
    out = capsys.readouterr().out
    assert "No file contents are sent" in out
    assert "MalwareBazaar: WannaCry" in out
    assert "MalwareBazaar has" in out                           # re-scored
    assert all(c[0] == "POST" for c in intel.calls)


def test_report_shows_reputation(case):
    from memtriage.report import build_report
    exe = files_of(case, 4242)[0]
    lookup_files(case, {"malwarebazaar": "mb-test"}, transport=FakeIntel(mb={exe.sha256}))
    html = build_report(load_case(case))
    assert "<th>Reputation</th>" in html and "MalwareBazaar: WannaCry" in html
