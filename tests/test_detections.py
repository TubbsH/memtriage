"""Handles (mutexes, lsass access), services and autostart (Run keys) detections.
Rows are modeled on what Volatility printed for the WannaCry and MemLabs Lab 1 images."""

import pytest

from memtriage.models import AutostartEntry, HandleRef, Process, Service, Snapshot
from memtriage.scoring import load_config, program_path, score_snapshot
from memtriage.volparse import parse_handles, parse_runkeys, parse_svcscan

OK = {k: True for k in ("pslist", "psscan", "pstree", "handles", "svcscan", "runkeys_user",
                        "runkeys_machine")}
DESKTOP = ("C:\\Users\\IEUser\\Desktop\\ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5"
           "babe8e080e41aa.bin\\")
WANNA_RUN = AutostartEntry(
    key="\\??\\C:\\Users\\IEUser\\ntuser.dat\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    name="tkwnjpfsktmsg478", data=f'""{DESKTOP}tasksche.exe""', user_hive=True)


def P(pid, name, path=None):
    return Process(pid=pid, ppid=1, name=name, audit_path=path, sources={"pslist", "psscan"})


def score(*procs, **kw):
    snap = Snapshot(processes={p.pid: p for p in procs}, plugin_ok=dict(OK), **kw)
    result = score_snapshot(snap)
    return {f.process.pid: {s.id: s for s in f.signals} for f in result.findings}, result


# --- parsers ------------------------------------------------------------------------------

def test_parse_handles():
    mutexes, procs = parse_handles([
        {"PID": 3812, "Process": "ed01ebfbc9eb5b", "Type": "Mutant", "GrantedAccess": 2031617,
         "Name": "MsWinZonesCacheCounterMutexA"},
        {"PID": 320, "Process": "csrss.exe", "Type": "Process", "GrantedAccess": 0x1FFFFF,
         "Name": "lsass.exe Pid 456"},
        {"PID": 456, "Process": "lsass.exe", "Type": "Process", "GrantedAccess": 0x1478,
         "Name": "lsass.exe Pid 456"},                              # itself: dropped
        {"PID": 1, "Process": "x", "Type": "File", "GrantedAccess": 1, "Name": "C:\\x"},
        {"PID": 2, "Process": "y", "Type": "Mutant", "GrantedAccess": 1, "Name": None}])
    assert [(m.pid, m.name) for m in mutexes] == [(3812, "MsWinZonesCacheCounterMutexA")]
    assert [(h.pid, h.name, h.target_pid, h.access) for h in procs] == [
        (320, "lsass.exe", 456, 0x1FFFFF)]


def test_parse_svcscan_dedupes():
    row = {"Name": "PlugPlay", "Display": "Plug and Play", "State": "SERVICE_RUNNING",
           "Start": "SERVICE_AUTO_START", "PID": 568, "Binary": "C:\\Windows\\svchost.exe",
           "Binary (Registry)": None, "Dll": None}
    assert len(parse_svcscan([row, dict(row)])) == 1


def test_parse_runkeys_skips_key_rows_and_duplicates():
    key = "\\??\\C:\\Users\\IEUser\\ntuser.dat\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    rows = [{"Key": key, "Type": "Key", "Name": None, "Data": ""},
            {"Key": key, "Type": "REG_SZ", "Name": "a", "Data": "x.exe",
             "Last Write Time": "2021-07-14 19:21:40+00:00"}]
    entries = parse_runkeys(rows + rows)
    assert len(entries) == 1 and entries[0].user_hive and entries[0].last_write


@pytest.mark.parametrize("command,path", [
    (f'""{DESKTOP}tasksche.exe""', ("\\users\\ieuser\\desktop\\ed01ebfbc9eb5bbea545af4d01bf5f"
     "1071661840480439c6e5babe8e080e41aa.bin\\tasksche.exe")),
    ('"C:\\Windows\\system32\\VBoxTray.exe"', "\\windows\\system32\\vboxtray.exe"),
    ("%SystemRoot%\\system32\\svchost.exe -k DcomLaunch", "\\windows\\system32\\svchost.exe"),
    ("%ProgramFiles%\\Windows Sidebar\\Sidebar.exe /autoRun",
     "\\program files\\windows sidebar\\sidebar.exe"),
    ("", None)])
def test_program_path(command, path):
    assert program_path(command) == path


# --- known mutex ---------------------------------------------------------------------------

def test_wannacry_mutex():
    sigs, _ = score(P(3812, "ed01ebfbc9eb5b"), mutexes=[
        HandleRef(3812, "ed01ebfbc9eb5b", "Mutant", "MsWinZonesCacheCounterMutexA"),
        HandleRef(3812, "ed01ebfbc9eb5b", "Mutant", "Global\\MsWinZonesCacheCounterMutexA0"),
        HandleRef(3812, "ed01ebfbc9eb5b", "Mutant", "MSCTF.Asm.MutexDefault1")])
    s = sigs[3812]["known_mutex"]
    assert "WannaCry" in s.reason and s.weight == 35
    assert s.evidence["mutexes"] == ["Global\\MsWinZonesCacheCounterMutexA0",
                                     "MsWinZonesCacheCounterMutexA"]


def test_ordinary_mutex_is_ignored():
    sigs, _ = score(P(1, "x.exe"), mutexes=[HandleRef(1, "x.exe", "Mutant", "MSCTF.Asm.X")])
    assert "known_mutex" not in sigs[1]


# --- lsass access ----------------------------------------------------------------------------

@pytest.mark.parametrize("holder,access,flagged", [
    ("evil.exe", 0x1010, True),         # PROCESS_VM_READ | QUERY_LIMITED: Mimikatz-style
    ("evil.exe", 0x1FFFFF, True),       # full access includes VM_READ
    ("evil.exe", 0x100000, False),      # SYNCHRONIZE only (svchost in the WannaCry image)
    ("csrss.exe", 0x1FFFFF, False),     # Windows components seen on both real images
    ("wininit.exe", 0x1FFFFF, False),
    ("System", 0x1438, False)])
def test_lsass_access(holder, access, flagged):
    sigs, _ = score(P(7, holder), P(456, "lsass.exe"), process_handles=[
        HandleRef(7, holder, "Process", "lsass.exe", access, 456)])
    assert ("lsass_access" in sigs[7]) is flagged


# --- autostart and services ------------------------------------------------------------------

def test_wannacry_run_key_is_a_system_finding_and_points_at_the_dropper():
    dropper = P(3812, "ed01ebfbc9eb5b", DESKTOP + "ed01eb.bin (1).exe")
    sigs, result = score(dropper, autostarts=[WANNA_RUN])
    (finding,) = result.system
    assert finding.id == "autostart_run_key" and finding.weight == 30
    assert "tkwnjpfsktmsg478" in finding.reason and "each logon" in finding.reason
    assert "user-writable folder" in finding.reason and "not running" in finding.reason
    s = sigs[3812]["autostart_entry"]                    # same folder as the dropper
    assert s.evidence["match"] == "folder" and s.weight == 20


def test_run_key_for_the_running_program_itself():
    proc = P(9, "updater.exe", "C:\\Users\\bob\\AppData\\Roaming\\x\\updater.exe")
    run = AutostartEntry(key="HKCU\\...\\Run", name="upd",
                         data='"C:\\Users\\bob\\AppData\\Roaming\\x\\updater.exe" /quiet',
                         user_hive=True)
    sigs, result = score(proc, autostarts=[run])
    assert sigs[9]["autostart_entry"].weight == 25
    assert result.system[0].pids == [9] and "running: PID 9" in result.system[0].reason


@pytest.mark.parametrize("data", [
    '"C:\\Windows\\system32\\VBoxTray.exe"',                          # both images
    "%ProgramFiles%\\Windows Sidebar\\Sidebar.exe /autoRun",           # Lab 1
    '"C:\\Users\\bob\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background'])
def test_normal_autostarts_are_not_findings(data):
    _, result = score(P(1, "x.exe"), autostarts=[AutostartEntry("k", "n", data)])
    assert result.system == []


def test_run_key_launching_encoded_powershell():
    run = AutostartEntry("HKLM\\...\\Run", "x",
                         "powershell -w hidden -enc SQBFAFgAKABOAGUAdwA=")
    _, result = score(P(1, "x.exe"), autostarts=[run])
    assert "encoded PowerShell" in result.system[0].reason


def test_suspicious_service():
    svc = Service("WinUpd", "Windows Update Helper", "SERVICE_RUNNING", "SERVICE_AUTO_START",
                  77, "C:\\ProgramData\\upd\\svc.exe", None, None)
    stopped = Service("Persist", None, "SERVICE_STOPPED", "SERVICE_AUTO_START", None,
                      "cmd.exe /c C:\\Users\\Public\\x.bat", None, None)
    sigs, result = score(P(77, "svc.exe"), services=[svc, stopped])
    assert "WinUpd" in sigs[77]["suspicious_service"].reason
    assert {f.evidence["service"] for f in result.system} == {"WinUpd", "Persist"}
    assert all(f.weight == 35 for f in result.system)


def test_system_findings_can_be_turned_off(tmp_path):
    cfg = load_config()
    cfg["rules"]["system_persistence"]["enabled"] = False
    snap = Snapshot(processes={}, plugin_ok=dict(OK), autostarts=[WANNA_RUN])
    assert score_snapshot(snap, cfg).system == []


def test_legitimate_program_in_run_key_is_not_flagged():
    # VBoxTray.exe in HKLM Run on both real images: normal installed software
    tray = P(1604, "VBoxTray.exe", "\\Device\\HarddiskVolume2\\Windows\\System32\\VBoxTray.exe")
    run = AutostartEntry("\\SystemRoot\\System32\\Config\\SOFTWARE\\Microsoft\\Windows\\"
                         "CurrentVersion\\Run", "VBoxTray",
                         '"C:\\Windows\\system32\\VBoxTray.exe"')
    sigs, result = score(tray, autostarts=[run])
    assert "autostart_entry" not in sigs[1604] and result.system == []
