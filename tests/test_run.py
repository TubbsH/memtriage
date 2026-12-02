"""The shared pipeline (used by both the CLI and the app) and dump helpers."""

import threading
import time
from pathlib import Path

import pytest

from memtriage.dumps import hex_lines, read_dump, region_bytes
from memtriage.pipeline import CaseExistsError, load_case, run_analysis
from memtriage.volrunner import DEFAULT_PLUGINS, PluginSpec, resolve_vol_command, run_plugin

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
SLOW = PluginSpec("windows.slow", "slow")


@pytest.fixture
def image(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    return img


def test_cancel_kills_running_plugin(tmp_path, image):
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    start = time.monotonic()
    result = run_plugin(SLOW, image, tmp_path / "raw", tmp_path / "d", tmp_path / "l",
                        resolve_vol_command(FAKEVOL), cancel=cancel)
    assert result.error == "cancelled" and not result.ok
    assert time.monotonic() - start < 10  # the fake sleeps 60s; it must have been killed


def test_timeout_kills_running_plugin(tmp_path, image):
    result = run_plugin(SLOW, image, tmp_path / "raw", tmp_path / "d", tmp_path / "l",
                        resolve_vol_command(FAKEVOL), timeout_s=0.5)
    assert result.error == "timed out after 0.5s"


def test_run_analysis_reports_progress(tmp_path, image):
    events = []
    outcome = run_analysis(
        image, tmp_path / "case", DEFAULT_PLUGINS, vol=FAKEVOL,
        on_plugin_start=lambda i, n, spec: events.append(("start", i, n, spec.key)),
        on_plugin_done=lambda i, n, res: events.append(("done", i, n, res.ok)))
    n = len(DEFAULT_PLUGINS)
    assert events[0] == ("start", 0, n, "info") and len(events) == 2 * n
    assert outcome.failures == 1 and not outcome.cancelled
    assert outcome.loaded.scores.findings[0].process.pid == 5555
    assert (tmp_path / "case" / "findings.json").exists()


def test_cancelled_analysis_keeps_partial_results(tmp_path, image):
    cancel = threading.Event()
    plugins = [DEFAULT_PLUGINS[1], SLOW, DEFAULT_PLUGINS[2]]  # pslist, slow, psscan
    threading.Timer(1.5, cancel.set).start()
    outcome = run_analysis(image, tmp_path / "case", plugins, vol=FAKEVOL, cancel=cancel)
    assert outcome.cancelled and outcome.loaded is None
    assert [r.key for r in outcome.results] == ["pslist", "slow"]
    partial = load_case(tmp_path / "case")  # the app offers to open this
    assert "hidden_process" in partial.scores.skipped_rules  # psscan never ran


def test_existing_case_needs_overwrite(tmp_path, image):
    run_analysis(image, tmp_path / "case", DEFAULT_PLUGINS[:2], vol=FAKEVOL)
    with pytest.raises(CaseExistsError):
        run_analysis(image, tmp_path / "case", DEFAULT_PLUGINS[:2], vol=FAKEVOL)
    run_analysis(image, tmp_path / "case", DEFAULT_PLUGINS[:2], vol=FAKEVOL, overwrite=True)


def test_missing_image(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_analysis(tmp_path / "nope.raw", tmp_path / "case", vol=FAKEVOL)


# --- dumps -----------------------------------------------------------------------------

def test_read_dump_stays_inside_dumps(tmp_path):
    (tmp_path / "dumps").mkdir()
    (tmp_path / "dumps" / "a.dmp").write_bytes(b"MZ" + b"\0" * 10)
    (tmp_path / "secret.txt").write_text("no")
    assert read_dump(tmp_path, "dumps/a.dmp").startswith(b"MZ")
    for bad in ("secret.txt", "dumps/../secret.txt", "../x", None, ""):
        assert read_dump(tmp_path, bad) is None


def test_region_bytes_falls_back_to_printed_hex(tmp_path):
    assert region_bytes(tmp_path, None, "4d 5a 90") == (b"MZ\x90", "volatility")
    assert region_bytes(tmp_path, None, "zz") == (None, None)


def test_hex_lines():
    lines = hex_lines(b"MZ\x90\x00hello\x00" + bytes(range(20)), base=0x1000)
    assert lines[0].startswith("000000001000  4d 5a 90 00")
    assert lines[0].endswith("MZ..hello.......")
    assert lines[1].startswith("000000001010")


def test_frozen_build_runs_bundled_volatility(monkeypatch, tmp_path):
    import sys
    gui = tmp_path / "memtriage.exe"
    cli = tmp_path / "memtriage-cli.exe"
    cli.write_bytes(b"")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(gui))
    assert resolve_vol_command() == [str(cli), "--volatility"]
    assert resolve_vol_command("C:/tools/vol.exe") == ["C:/tools/vol.exe"]  # override wins
