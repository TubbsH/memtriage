"""Timeline export for Timesketch / Plaso, and merging with a Plaso timeline."""

import csv
import json
from pathlib import Path

import pytest

from memtriage.cli import main
from memtriage.pipeline import load_case, run_analysis
from memtriage.timeline import (
    L2T_FIELDS,
    case_events,
    export_timeline,
    read_timeline,
    safe_cell,
)

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
EXCEL_PAYLOAD = "=cmd|' /C calc'!A0"

# Shaped like Plaso's `psort -o json_line` output (one JSON object per line).
PLASO_LINES = [
    {"__container_type__": "event", "__type__": "AttributeContainer",
     "data_type": "windows:prefetch:execution", "parser": "prefetch",
     "timestamp": 1764494100000000, "timestamp_desc": "Last Time Executed",
     "message": "Prefetch [POWERSHELL.EXE] was executed", "filename": "/Windows/Prefetch/X.pf"},
    {"__container_type__": "event_data", "data_type": "x"},      # not an event: skipped
    {"__container_type__": "event", "data_type": "fs:stat", "parser": "filestat",
     "timestamp": 1764460800000000, "timestamp_desc": "Creation Time",
     "message": "evil.dll created"},
]


@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL)
    return tmp_path / "case"


@pytest.fixture
def plaso_file(tmp_path):
    p = tmp_path / "plaso.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in PLASO_LINES) + "\nnot json\n\n")
    return p


def test_case_events(case):
    events = case_events(load_case(case))
    kinds = [e["data_type"] for e in events]
    assert kinds.count("memtriage:process:start") == 7
    assert kinds.count("memtriage:network:connection") == 1  # only one has a Created time
    assert kinds.count("memtriage:image:capture") == 1
    assert [e["timestamp"] for e in events] == sorted(e["timestamp"] for e in events)

    ps = next(e for e in events if e.get("pid") == 4242 and e["data_type"].endswith("start"))
    assert ps["datetime"] == "2026-11-30T09:15:42.000000Z"
    assert ps["timestamp_desc"] == "Process Creation Time"
    assert ps["memtriage_severity"] == "critical" and ps["memtriage_score"] >= 70
    assert "memtriage_critical" in ps["tag"] and "-enc" in ps["command_line"]
    assert "[memtriage CRITICAL" in ps["message"]
    clean = next(e for e in events if e.get("pid") == 612)
    assert clean["memtriage_severity"] == "none" and "tag" not in clean


def test_jsonl_round_trips_through_reader(case, tmp_path):
    out = tmp_path / "t.jsonl"
    ours, total = export_timeline(load_case(case), out)
    assert ours == total == 14              # incl. 1 Run-key event, 4 scheduled-task ones
    back = list(read_timeline(out))
    assert len(back) == 14 and back[0]["datetime"].endswith("Z")
    assert all({"message", "datetime", "timestamp_desc"} <= set(e) for e in back)


def test_merge_with_plaso(case, plaso_file, tmp_path):
    out = tmp_path / "merged.jsonl"
    ours, total = export_timeline(load_case(case), out, merge=[plaso_file])
    assert total == ours + 2                                     # 2 real Plaso events
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert [r["timestamp"] for r in rows] == sorted(r["timestamp"] for r in rows)
    plaso = [r for r in rows if r["source"] == "plaso"]
    assert {r["parser"] for r in plaso} == {"prefetch", "filestat"}
    assert plaso[0]["datetime"] == "2025-11-30T00:00:00.000000Z"
    assert not any(k.startswith("__") for r in plaso for k in r)


def test_l2tcsv(case, tmp_path):
    hostile = tmp_path / "hostile.jsonl"           # a merged event whose text starts a cell
    hostile.write_text(json.dumps({"timestamp": 1764460800000000, "timestamp_desc": "Time",
                                   "message": EXCEL_PAYLOAD, "hostname": "=evil()"}) + "\n")
    out = tmp_path / "t.csv"
    export_timeline(load_case(case), out, merge=[hostile])     # .csv -> l2tcsv
    with out.open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        assert reader.fieldnames == L2T_FIELDS
        lines = list(reader)
    ps = next(r for r in lines if "PID 4242" in r["desc"])
    assert ps["date"] == "11/30/2026" and ps["time"] == "09:15:42" and ps["timezone"] == "UTC"
    assert ps["MACB"] == "...B" and ps["source"] == "MEMORY"
    assert "memtriage_critical" in ps["notes"]
    assert ps["user"] == "-" and ps["host"] == "-" and ps["inode"] == "-"  # Plaso's "empty"
    bad = next(r for r in lines if EXCEL_PAYLOAD in r["desc"])
    assert bad["short"] == "'" + EXCEL_PAYLOAD and bad["host"] == "'=evil()"
    assert not any(v.startswith(("=", "+", "@")) for r in lines for v in r.values())


@pytest.mark.parametrize("value,expected", [
    ("=1+1", "'=1+1"), ("+x", "'+x"), ("-x", "'-x"), ("@SUM(A1)", "'@SUM(A1)"),
    ("normal", "normal"), (None, ""), (42, "42"),
    ("-", "-"), ("-1", "-1"), ("+3.5", "+3.5"), ("-2+3", "'-2+3")])
def test_safe_cell(value, expected):
    assert safe_cell(value) == expected


def test_cli_timeline(case, plaso_file, tmp_path, capsys):
    assert main(["timeline", str(case)]) == 0
    assert (case / "timeline.jsonl").exists()
    out = tmp_path / "x.csv"
    capsys.readouterr()
    assert main(["timeline", str(case), "-o", str(out), "--merge", str(plaso_file)]) == 0
    said = capsys.readouterr().out
    assert "Wrote 16 events" in said and "14 from memtriage (+2 merged)" in said
    assert len(out.read_text(encoding="utf-8").splitlines()) == 17   # header + 16
    with pytest.raises(SystemExit, match="no timeline file"):
        main(["timeline", str(case), "--merge", str(tmp_path / "missing.jsonl")])
