import json
import sys
from pathlib import Path

import pytest

from memtriage.cli import main
from memtriage.volparse import build_processes, flatten
from memtriage.volrunner import PluginSpec, count_rows, resolve_vol_command, run_plugin

FAKEVOL = str(Path(__file__).parent / "fakevol.py")


@pytest.fixture
def image(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\x00" * 1024)
    return img


def test_resolve_vol_command_py_script():
    assert resolve_vol_command("vol.py") == [sys.executable, "vol.py"]
    assert resolve_vol_command("C:/tools/vol.exe") == ["C:/tools/vol.exe"]


def test_flatten_and_count_tree_rows():
    rows = json.loads((Path(__file__).parent / "fixtures/windows.pstree.json").read_text())
    assert count_rows(rows) == 4
    assert [r["PID"] for r in flatten(rows)] == [4, 612, 3120, 4242]
    assert all("__children" not in r for r in flatten(rows))


def test_run_plugin_success(tmp_path, image):
    result = run_plugin(PluginSpec("windows.pslist", "pslist"), image, tmp_path / "raw",
                        tmp_path / "dumps", tmp_path / "logs",
                        resolve_vol_command(FAKEVOL), case_root=tmp_path)
    assert result.ok
    assert result.rows == 6
    assert result.output == "raw/pslist.json"
    assert (tmp_path / "raw/pslist.json").exists()


def test_run_plugin_failure_is_recorded(tmp_path, image):
    spec = PluginSpec("windows.malware.processghosting", "processghosting")
    result = run_plugin(spec, image, tmp_path / "raw", tmp_path / "dumps", tmp_path / "logs",
                        resolve_vol_command(FAKEVOL), case_root=tmp_path)
    assert not result.ok
    assert "Unsatisfied requirement" in result.error
    assert (tmp_path / "logs/processghosting.stderr.txt").exists()


def test_analyze_end_to_end(tmp_path, image, capsys):
    case = tmp_path / "case"
    rc = main(["analyze", str(image), "-o", str(case), "--vol", FAKEVOL])
    assert rc == 0

    manifest = json.loads((case / "manifest.json").read_text())
    status = {p["key"]: p["ok"] for p in manifest["plugins"]}
    # processghosting has no fixture: it must fail without stopping the run
    assert [k for k, ok in status.items() if not ok] == ["processghosting"]

    assert list((case / "dumps").glob("*.dmp")), "malfind --dump should write regions"

    snap = json.loads((case / "snapshot.json").read_text())
    assert snap["plugin_ok"]["processghosting"] is False
    procs = {p["pid"]: p for p in snap["processes"]}
    assert procs[5555]["sources"] == ["psscan"]           # hidden from pslist
    assert procs[900]["sources"] == ["pslist", "psscan"]
    assert "-enc" in procs[4242]["cmdline"]
    region = next(r for r in snap["regions"] if r["pid"] == 4242)
    assert region["dump_file"] == "dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp"
    out = capsys.readouterr().out
    assert "1 seen only by psscan" in out and "1 external connections of 3" in out


def test_parse_command_rebuilds_snapshot(tmp_path, image):
    case = tmp_path / "case"
    main(["analyze", str(image), "-o", str(case), "--vol", FAKEVOL])
    (case / "snapshot.json").unlink()
    assert main(["parse", str(case)]) == 0
    assert (case / "snapshot.json").exists()
    with pytest.raises(SystemExit, match="No memtriage case"):
        main(["parse", str(tmp_path / "missing")])


def test_analyze_refuses_to_overwrite(tmp_path, image):
    case = tmp_path / "case"
    assert main(["analyze", str(image), "-o", str(case), "--vol", FAKEVOL,
                 "--plugins", "pslist"]) == 0
    assert main(["analyze", str(image), "-o", str(case), "--vol", FAKEVOL,
                 "--plugins", "pslist"]) == 2


def test_unknown_plugin_rejected(tmp_path, image):
    with pytest.raises(SystemExit, match="unknown plugin"):
        main(["analyze", str(image), "-o", str(tmp_path / "c"), "--plugins", "nope"])


def test_build_processes_without_psscan(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    src = Path(__file__).parent / "fixtures/windows.pslist.json"
    (raw / "pslist.json").write_text(src.read_text())
    procs = build_processes(raw)
    assert len(procs) == 6 and procs[900].name == "lsass.exe"
