"""Extracted-file analysis (no Ghidra needed) and the Ghidra worker protocol."""

import json
import sys
import threading
from pathlib import Path

import pytest

from memtriage.fileinfo import extract_strings, load_all, pe_info
from memtriage.ghidra import find_ghidra, run_ghidra
from memtriage.models import Process, Snapshot
from memtriage.pipeline import analyze_files, load_case, run_analysis
from memtriage.scoring import is_bitcoin_address, score_snapshot

FAKEVOL = str(Path(__file__).parent / "fakevol.py")
FAKEGHIDRA = str(Path(__file__).parent / "fakeghidra.py")
WANNACRY_BTC = ["13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94", "115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn",
                "12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw"]


def make_pe(imports: dict[str, list[str]], extra: bytes = b"") -> bytes:
    """A tiny valid 32-bit PE with an import table, built byte by byte."""
    import struct
    sect_rva, sect_raw, size = 0x1000, 0x200, 0x1000
    body = bytearray(size)
    names_off = 0x400
    descs, iat_lists, cursor = [], [], names_off
    for dll, funcs in imports.items():
        dll_rva = sect_rva + cursor
        body[cursor:cursor + len(dll) + 1] = dll.encode() + b"\0"
        cursor += len(dll) + 2
        thunks = []
        for fn in funcs:
            hint_rva = sect_rva + cursor
            body[cursor:cursor + 2 + len(fn) + 1] = b"\0\0" + fn.encode() + b"\0"
            cursor += 2 + len(fn) + 2
            thunks.append(hint_rva)
        iat_lists.append((dll_rva, thunks))
    thunk_off = cursor + (4 - cursor % 4)
    for dll_rva, thunks in iat_lists:
        first = sect_rva + thunk_off
        for t in thunks + [0]:
            body[thunk_off:thunk_off + 4] = struct.pack("<I", t)
            thunk_off += 4
        descs.append(struct.pack("<IIIII", first, 0, 0, dll_rva, first))
    desc_off = 0x100
    table = b"".join(descs) + b"\0" * 20
    body[desc_off:desc_off + len(table)] = table
    body[0x800:0x800 + len(extra)] = extra
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    opt = bytearray(0xE0)
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", opt, 0, 0x10B, 0, 0, size, 0, 0,
                     sect_rva, sect_rva, 0, 0x400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0,
                     sect_rva + size, 0x200, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", opt, 96 + 8, sect_rva + desc_off, len(table))  # import dir
    sect = struct.pack("<8sIIIIIIHHI", b".text", size, sect_rva, size, sect_raw, 0, 0, 0, 0,
                       0x60000020)
    header = bytes(dos) + coff + bytes(opt) + sect
    return header + b"\0" * (sect_raw - len(header)) + bytes(body)


# --- facts --------------------------------------------------------------------------------

def test_extract_strings_ascii_and_utf16():
    # strings end in NUL terminators, as in real binaries
    data = (b"\x00\x01hello world\x00\xffshort\x00\x00\x00"
            + "Wide string here".encode("utf-16-le") + b"\x00\x00")
    assert extract_strings(data) == ["hello world", "Wide string here"]


def test_pe_info_reads_imports():
    pe = make_pe({"KERNEL32.dll": ["CreateFileW", "WriteProcessMemory"],
                  "ADVAPI32.dll": ["CreateServiceA"]})
    is_pe, arch, imports = pe_info(pe)
    assert is_pe and arch == "x86"
    assert imports == ["kernel32.dll!CreateFileW", "kernel32.dll!WriteProcessMemory",
                       "advapi32.dll!CreateServiceA"]


def test_pe_info_rejects_non_pe_and_garbage():
    assert pe_info(b"\x90" * 100) == (False, None, [])
    assert pe_info(b"MZ" + b"\xff" * 100) == (False, None, [])


@pytest.mark.parametrize("addr,ok", [(a, True) for a in WANNACRY_BTC] + [
    ("13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb95", False),   # one character changed
    ("1111111111111111111111111111111111", False),
    ("not an address", False)])
def test_bitcoin_checksum(addr, ok):
    assert is_bitcoin_address(addr) is ok


# --- rules on top of the facts ----------------------------------------------------------------

def fa(pid=1, imports=(), strings=(), kind="executable"):
    from memtriage.fileinfo import FileAnalysis
    return FileAnalysis(file=f"dumps/{pid}.x.0x400000.dmp", pid=pid, process="x.exe", kind=kind,
                        size=10, sha256="0", is_pe=True, imports=list(imports),
                        strings=list(strings))


def signals_for(files, plugin_ok=True):
    snap = Snapshot(processes={1: Process(pid=1, ppid=None, name="x.exe",
                                          sources={"pslist", "psscan"})},
                    files=files, plugin_ok={"fileanalysis": plugin_ok})
    return score_snapshot(snap).findings[0].signals


def test_capabilities_from_imports_and_runtime_strings():
    sigs = signals_for([fa(imports=["kernel32.dll!VirtualAllocEx"],
                           strings=["WriteProcessMemory", "CreateRemoteThread", "hello"])])
    s = next(s for s in sigs if s.id == "file_capabilities")
    assert "inject code into other processes" in s.reason and s.weight == 25
    assert s.evidence["apis"] == ["createremotethread", "virtualallocex", "writeprocessmemory"]


def test_capability_needs_its_minimum():
    sigs = signals_for([fa(imports=["advapi32.dll!CryptEncrypt"])])  # crypto needs 2
    assert not [s for s in sigs if s.id == "file_capabilities"]


def test_wannacry_indicators():
    strings = ["13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94",
               "/c vssadmin delete shadows /all /quiet & wmic shadowcopy delete",
               "Send $%d worth of bitcoin to this address:",
               "icacls . /grant Everyone:F /T /C /Q",
               "12345678901234567890123456789012345"]  # random digits: not an address
    sigs = {s.evidence["indicator"]: s for s in signals_for([fa(strings=strings)])
            if s.id == "file_iocs"}
    assert set(sigs) == {"a Bitcoin address", "shadow copy / backup deletion",
                         "ransom note text", "permissions opened to Everyone"}
    assert sigs["a Bitcoin address"].evidence["matches"] == [WANNACRY_BTC[0]]
    assert sigs["a Bitcoin address"].weight == 20


def test_file_rules_not_checked_without_analysis():
    snap = Snapshot(processes={1: Process(pid=1, ppid=None, name="x.exe")}, plugin_ok={})
    skipped = score_snapshot(snap).skipped_rules
    assert skipped["file_capabilities"] == ["fileanalysis"]


# --- pipeline -----------------------------------------------------------------------------

@pytest.fixture
def case(tmp_path):
    img = tmp_path / "mem.raw"
    img.write_bytes(b"\0" * 64)
    run_analysis(img, tmp_path / "case", vol=FAKEVOL)  # extracts 4242 and 900
    return tmp_path / "case"


def test_analysis_runs_after_extraction(case):
    loaded = load_case(case)
    assert loaded.snapshot.plugin_ok["fileanalysis"] is True
    files = {f.file for f in loaded.snapshot.files}
    assert "dumps/4242.powershell.exe.0x400000.dmp" in files
    assert "dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp" in files     # regions too
    manifest = json.loads((case / "manifest.json").read_text())
    assert manifest["file_analysis"]["ok"] and "ghidra" not in manifest["file_analysis"]


def test_quarantined_files_are_analyzed_in_memory(case):
    from memtriage.quarantine import quarantine_process
    quarantine_process(case, load_case(case).snapshot, 4242)
    analyze_files(case, [4242])
    assert not list((case / "dumps").glob("4242.*"))                 # still quarantined
    assert {f.file for f in load_all(case)} >= {"dumps/4242.powershell.exe.0x400000.dmp"}


# --- Ghidra worker protocol (fake worker, no JVM) ----------------------------------------------

@pytest.fixture
def fake_worker(monkeypatch):
    monkeypatch.setattr("memtriage.ghidra.worker_command",
                        lambda job: [sys.executable, FAKEGHIDRA, str(job)])


def test_run_ghidra_records_results_and_failures(case, fake_worker, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKEGHIDRA_FAIL", "pid.4242.vad")
    snap = load_case(case).snapshot
    progress = []
    run = run_ghidra(case, snap, None, tmp_path, ["CreateServiceA"],
                     on_progress=lambda i, n, f: progress.append((i, n)))
    assert run.ok and run.failed == ["dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp"]
    assert run.files == len(progress) - 1
    records = {f.file: f.ghidra for f in load_all(case)}
    assert records["dumps/4242.powershell.exe.0x400000.dmp"]["mode"] == "pe"
    assert records["dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp"] == {"ok": False, "error": "boom"}
    # 900's region was never dumped (Volatility said "Disabled"), so it has no file
    assert not any(f.startswith("dumps/pid.900.vad") for f in records)


def test_raw_regions_get_their_address_and_bitness(case, fake_worker, tmp_path):
    from memtriage.fileinfo import FileAnalysis
    snap = load_case(case).snapshot
    snap.files = [f for f in snap.files if f.kind == "region"]
    run_ghidra(case, snap, None, tmp_path, [])
    region = {f.file: f.ghidra for f in load_all(case)}["dumps/pid.4242.vad.0x1f0000-0x1fffff.dmp"]
    assert region["mode"] == "raw64" and region["base"] == 0x1F0000  # 64-bit image, real base
    assert FileAnalysis  # imported for clarity of the record type


def test_run_ghidra_cancel(case, fake_worker, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKEGHIDRA_SLOW", "1")
    cancel = threading.Event()
    threading.Timer(1.0, cancel.set).start()
    run = run_ghidra(case, load_case(case).snapshot, None, tmp_path, [], cancel=cancel)
    assert run.cancelled and not run.ok


def test_find_ghidra(tmp_path, monkeypatch):
    fake = tmp_path / "ghidra_99.0_PUBLIC"
    (fake / "support").mkdir(parents=True)
    (fake / "support" / "launch.properties").write_text("x")
    assert find_ghidra(fake) == fake
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(fake))
    assert find_ghidra() == fake
    assert find_ghidra(tmp_path / "nope") == fake  # bad explicit path falls back to env
