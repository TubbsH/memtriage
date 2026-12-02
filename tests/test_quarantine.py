"""Quarantine: memtriage reads and reports; defanging extracted malware is opt-in."""

import json
from pathlib import Path

import pytest

from memtriage.cli import main
from memtriage.dumps import region_bytes
from memtriage.pipeline import load_case, run_analysis
from memtriage.quarantine import (
    MAGIC,
    QuarantineError,
    dumped_regions,
    is_quarantined,
    list_quarantine,
    quarantine_file,
    quarantine_process,
    read_log,
    read_quarantined,
    restore_file,
    restore_process,
)

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
DUMP = "dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp"
PAYLOAD = b"MZ\x90\x00" + b"MEMTRIAGE-TEST-MARKER" + bytes(range(256)) * 4


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL, extract_level=None)
    return tmp_path / "case"


def test_analysis_keeps_raw_dumps_by_default(case):
    """Read and report: nothing is quarantined unless someone asks."""
    assert (case / DUMP).is_file()
    assert list_quarantine(case) == []


def test_roundtrip_defangs_verifies_and_restores(case):
    (case / DUMP).write_bytes(PAYLOAD)
    entry = quarantine_file(case, DUMP, pid=4242, process="powershell.exe", reason="test")
    qfile = case / entry.quarantined
    raw_on_disk = qfile.read_bytes()

    assert not (case / DUMP).exists()               # original removed
    assert raw_on_disk.startswith(MAGIC)
    assert b"MZ\x90" not in raw_on_disk[200:]        # payload no longer matches its bytes
    assert b"MEMTRIAGE-TEST-MARKER" not in raw_on_disk
    assert read_quarantined(qfile) == PAYLOAD     # but decodes exactly
    assert read_quarantined(qfile, limit=4) == b"MZ\x90\x00"
    assert is_quarantined(case, DUMP)

    restore_file(case, entry.quarantined)
    assert (case / DUMP).read_bytes() == PAYLOAD
    assert not qfile.exists()
    assert [e["action"] for e in read_log(case)] == ["quarantine", "restore"]


def test_damaged_quarantine_file_is_not_restored(case):
    entry = quarantine_file(case, DUMP)
    qfile = case / entry.quarantined
    data = bytearray(qfile.read_bytes())
    data[-1] ^= 0xFF
    qfile.write_bytes(bytes(data))
    with pytest.raises(QuarantineError, match="SHA-256"):
        restore_file(case, entry.quarantined)
    assert qfile.exists() and not (case / DUMP).exists()  # nothing half-done


@pytest.mark.parametrize("bad", ["manifest.json", "dumps/../manifest.json", "../x.dmp"])
def test_refuses_paths_outside_dumps(case, bad):
    with pytest.raises(QuarantineError):
        quarantine_file(case, bad)
    assert (case / "manifest.json").exists()


def test_hex_view_and_reparse_still_see_quarantined_region(case):
    loaded = load_case(case)
    quarantine_process(case, loaded.snapshot, 4242)
    data, source = region_bytes(case, DUMP, None)
    assert source == "quarantine" and data.startswith(b"MZ")

    reloaded = load_case(case)  # re-parse: the region must keep its dump_file
    region = reloaded.snapshot.regions_for(4242)[0]
    assert region.dump_file == DUMP
    assert dumped_regions(case, reloaded.snapshot, 4242) == (0, 1)

    restore_process(case, reloaded.snapshot, 4242)
    assert dumped_regions(case, load_case(case).snapshot, 4242) == (1, 0)


def test_cli_quarantine_list_and_restore(case, capsys):
    assert main(["quarantine", str(case)]) == 0        # default: high and above
    out = capsys.readouterr().out
    assert "quarantined  PID 4242" in out and "not the computer" in out
    assert main(["quarantine", str(case), "--list"]) == 0
    assert "1 quarantined file(s)" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="--pid N"):
        main(["restore", str(case)])
    assert main(["restore", str(case), "--all"]) == 0
    assert (case / DUMP).is_file()
    log = [json.loads(x) for x in (case / "quarantine" / "log.jsonl").read_text().splitlines()]
    assert [e["action"] for e in log] == ["quarantine", "restore"]
    assert log[0]["reason"].startswith("score 90")


def test_cli_analyze_offers_quarantine(tmp_path, capsys):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    main(["analyze", str(img), "-o", str(tmp_path / "c"), "--vol", FAKEVOL])
    out = capsys.readouterr().out
    assert "memtriage quarantine" in out and "--severity high" in out
