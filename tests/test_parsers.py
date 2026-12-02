from pathlib import Path

import pytest

from memtriage.models import Connection, Module
from memtriage.volparse import (
    _bool,
    _int,
    _str,
    load_rows,
    parse_hollowprocesses,
    parse_ldrmodules,
    parse_malfind,
    parse_netscan,
    parse_pebmasquerade,
    parse_processes,
)

FIX = Path(__file__).parent / "fixtures"


def rows(name):
    return load_rows(FIX / f"{name}.json")


@pytest.mark.parametrize("value,expected", [
    (5, 5), ("5", 5), ("0x1f", 31), (None, None), ("N/A", None), (True, None)])
def test_int(value, expected):
    assert _int(value) == expected


@pytest.mark.parametrize("value,expected", [
    (True, True), (0, False), ("False", False), ("yes", True), (None, None), ("?", None)])
def test_bool(value, expected):
    assert _bool(value) == expected


@pytest.mark.parametrize("value", [None, "", "N/A", "Disabled", "Error outputting to file"])
def test_str_absent(value):
    assert _str(value) is None


def test_processes_merge_all_sources():
    procs = parse_processes(rows("windows.pslist"), rows("windows.psscan"),
                            rows("windows.pstree"), rows("windows.cmdline"))
    assert len(procs) == 7
    ps = procs[4242]
    assert ps.path.endswith("powershell.exe") and "HarddiskVolume3" in ps.audit_path
    assert "-enc" in ps.cmdline  # cmdline plugin beats pstree's shorter Cmd
    assert procs[5555].sources == {"psscan"}
    assert procs[4].cmdline is None and procs[4].path is None


def test_processes_skip_rows_without_pid():
    procs = parse_processes([{"PID": None, "ImageFileName": "x"}, {"PID": 8, "PPID": 4}])
    assert list(procs) == [8]


def test_malfind(tmp_path):
    (tmp_path / "dumps").mkdir()
    (tmp_path / "dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp").write_bytes(b"MZ")
    regions = parse_malfind(rows("windows.malware.malfind"), case_root=tmp_path)
    ps, lsass = regions
    assert ps.has_pe_header and ps.size == 0x10000 and ps.private is True
    assert ps.dump_file == "dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp"
    assert not lsass.has_pe_header and lsass.notes is None
    assert lsass.dump_file is None  # "Disabled" means not dumped


def test_malfind_dump_missing_on_disk(tmp_path):
    regions = parse_malfind(rows("windows.malware.malfind"), case_root=tmp_path)
    assert regions[0].dump_file is None


def test_ldrmodules_unlinked():
    mods = parse_ldrmodules(rows("windows.malware.ldrmodules"))
    exe, ntdll, evil = mods
    assert not exe.unlinked  # the .exe is never in InInit; that is normal
    assert not ntdll.unlinked
    assert evil.unlinked


def test_module_dll_missing_from_init_only():
    m = Module(1, "p", 0, in_load=True, in_init=False, in_mem=True, mapped_path="\\x\\a.dll")
    assert m.unlinked


def test_netscan():
    conns = parse_netscan(rows("windows.netscan"))
    assert [c.is_external for c in conns] == [True, False, False]
    assert conns[0].pid == 4242 and conns[0].foreign_port == 443


@pytest.mark.parametrize("addr,external", [
    ("8.8.8.8", True), ("127.0.0.1", False), ("192.168.1.9", False), ("172.15.0.1", True),
    ("172.31.0.1", False), ("*", False), ("::", False), ("2606:4700::1", True),
    ("fe80::1", False), (None, False)])
def test_connection_external(addr, external):
    assert Connection("TCPv4", None, None, addr, 1, None, 1, None).is_external is external


def test_hollowing_and_masquerade():
    assert parse_hollowprocesses(rows("windows.malware.hollowprocesses"))[0].pid == 5555
    m = parse_pebmasquerade(rows("windows.malware.pebmasquerade"))[0]
    assert m.path_spoofed and not m.cmdline_spoofed and m.peb_path.endswith("svchost.exe")
