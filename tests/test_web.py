import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from memtriage.cli import main
from memtriage.web.app import create_app, hex_rows, read_dump

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    out = tmp_path / "case"
    assert main(["analyze", str(img), "-o", str(out), "--vol", FAKEVOL]) == 0
    return out


@pytest.fixture
def client(case):
    return TestClient(create_app(case))


def test_overview(client):
    r = client.get("/")
    assert r.status_code == 200
    html = r.text
    assert "scvhost.exe" in html and "powershell.exe" in html
    assert html.index("scvhost.exe") < html.index("powershell.exe")  # ranked by score
    assert "process_ghosting" in html and "Not checked" in html     # failed plugin shown
    assert "windows.malware.processghosting" in html


def test_process_page(client):
    html = client.get("/process/4242").text
    assert "Why it scored 90" in html
    assert "encoded PowerShell" in html
    assert "4d 5a 90 00" in html                    # hex view of the dumped region
    assert "First 64 bytes of the dumped region" in html
    assert "evil.dll" in html and "185.220.101.4" in html
    assert 'href="/process/3120"' in html           # parent link (explorer)


def test_sensitive_multiplier_shown(client):
    html = client.get("/process/900").text
    assert "15 × 3" in html and "sensitive process" in html
    assert "Region was not dumped" in html          # falls back to Volatility's hexdump


def test_unknown_process_404(client):
    assert client.get("/process/99999").status_code == 404
    assert client.get("/api/process/99999").status_code == 404


def test_tree(client):
    html = client.get("/tree").text
    assert 'href="/process/4242"' in html and 'href="/process/612"' in html
    # powershell is nested under explorer
    assert html.index('href="/process/3120"') < html.index('href="/process/4242"')


def test_api(client):
    findings = client.get("/api/findings").json()
    assert findings["findings"][0]["process"]["pid"] == 5555
    proc = client.get("/api/process/4242").json()
    assert proc["finding"]["score"] == 90 and len(proc["regions"]) == 1
    assert client.get("/api/manifest").json()["plugins"]
    assert client.get("/api/snapshot").json()["processes"]


def test_memory_strings_are_escaped(case):
    """Command lines come from the (possibly hostile) memory image: never render as HTML."""
    raw = case / "raw" / "cmdline.json"
    rows = json.loads(raw.read_text())
    rows[2]["Args"] = 'powershell -enc AAAAAAAAAA <script>alert("x")</script><img src=x onerror=alert(1)>'
    raw.write_text(json.dumps(rows))
    assert main(["score", str(case), "--reparse"]) == 0
    client = TestClient(create_app(case))
    for url in ("/", "/process/4242", "/tree"):
        html = client.get(url).text
        assert "<script>alert" not in html and "<img src=x" not in html
        assert "&lt;script&gt;" in html


def test_reloads_when_case_is_rescored(case, client, tmp_path):
    assert "suspicious_cmdline" in client.get("/process/4242").text
    cfg = tmp_path / "c.yaml"
    cfg.write_text("rules:\n  suspicious_cmdline: {enabled: false}\n")
    assert main(["score", str(case), "--config", str(cfg)]) == 0
    assert "suspicious_cmdline" not in client.get("/process/4242").text


def test_case_not_ready(tmp_path):
    (tmp_path / "manifest.json").write_text("{}")
    r = TestClient(create_app(tmp_path)).get("/")
    assert r.status_code == 200 and "isn't ready" in r.text and "findings.json" in r.text


def test_read_dump_stays_inside_dumps(case):
    assert read_dump(case, "dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp").startswith(b"MZ")
    for bad in ("manifest.json", "dumps/../manifest.json", "../case/manifest.json", None, ""):
        assert read_dump(case, bad) is None


def test_hex_rows():
    rows = hex_rows(b"MZ\x90\x00hello\x00" + bytes(range(20)), base=0x1000)
    assert rows[0]["offset"] == 0x1000 and rows[1]["offset"] == 0x1010
    assert rows[0]["hex"].startswith("4d 5a 90 00")
    assert rows[0]["ascii"].startswith("MZ..hello.")
