"""Rules added after testing on real images. Rows are taken from the WannaCry-infected
Windows 7 image (University of Zaragoza course) and MemLabs Lab 1."""

import pytest

from memtriage.models import Connection, InjectedRegion, Process, Snapshot
from memtriage.scoring import score_snapshot

ALL_OK = {k: True for k in ("pslist", "psscan", "pstree", "cmdline", "malfind", "ldrmodules",
                            "netscan", "hollowprocesses", "pebmasquerade", "processghosting")}
DESKTOP = ("\\Device\\HarddiskVolume2\\Users\\IEUser\\Desktop\\"
           "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa.bin\\")


def signals(*procs, pid, **kw):
    snap = Snapshot(processes={p.pid: p for p in procs}, plugin_ok=dict(ALL_OK), **kw)
    finding = next(f for f in score_snapshot(snap).findings if f.process.pid == pid)
    return {s.id: s for s in finding.signals}


def P(pid, name, audit=None, path=None):
    return Process(pid=pid, ppid=1, name=name, audit_path=audit, path=path,
                   sources={"pslist", "psscan"}, create_time="2021-07-14T19:00:00+00:00")


# --- user_writable_path ---------------------------------------------------------------

def test_wannacry_runs_from_desktop():
    sig = signals(P(816, "@WanaDecryptor", audit=DESKTOP + "@WanaDecryptor@.exe"), pid=816)
    assert "user-writable folder" in sig["user_writable_path"].reason


@pytest.mark.parametrize("path,flagged", [
    ("C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe", True),
    ("C:\\ProgramData\\x\\svc.exe", True),
    ("C:\\Windows\\Temp\\x.exe", True),
    ("C:\\Users\\Public\\x.exe", True),
    ("C:\\Windows\\System32\\svchost.exe", False),
    ("C:\\Program Files\\WinRAR\\WinRAR.exe", False),
    # Per-user installs by design, and the capture tool that took the image
    ("C:\\Users\\bob\\AppData\\Local\\Discord\\app-1.0\\Discord.exe", False),
    ("\\Device\\HarddiskVolume2\\Users\\SmartNet\\Downloads\\DumpIt\\DumpIt.exe", False),
])
def test_user_writable_path(path, flagged):
    name = path.rsplit("\\", 1)[-1]
    assert ("user_writable_path" in signals(P(1, name, path=path), pid=1)) is flagged


# --- double_extension -----------------------------------------------------------------

@pytest.mark.parametrize("file_name,flagged", [
    ("ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa.bin (1).exe", True),
    ("invoice.pdf.exe", True),
    ("Photo.JPG .scr", True),
    ("report.docx.js", True),
    ("setup.exe", False),
    ("python3.12.exe", False),       # version numbers are not extensions
    ("vcredist_x64.exe", False),
])
def test_double_extension(file_name, flagged):
    sig = signals(P(1, file_name[:14], path="C:\\Users\\bob\\Downloads\\" + file_name), pid=1)
    assert ("double_extension" in sig) is flagged


# --- suspicious_port ------------------------------------------------------------------

def conn(pid, local, lport, remote, rport, state):
    return Connection("TCPv4", local, lport, remote, rport, state, pid, None)


def test_tor_socks_listener():
    # taskhsvc.exe (WannaCry's renamed Tor) listening on Tor's SOCKS port
    sig = signals(P(3920, "taskhsvc.exe"), pid=3920,
                  connections=[conn(3920, "127.0.0.1", 9050, "0.0.0.0", 0, "LISTENING")])
    assert "Tor SOCKS proxy" in sig["suspicious_port"].reason


def test_outgoing_tor_relay_and_normal_ports():
    sig = signals(P(1, "x.exe"), P(2, "y.exe"), pid=1, connections=[
        conn(1, "10.0.2.15", 49184, "130.89.149.57", 9001, "ESTABLISHED"),
        conn(2, "10.0.2.15", 49185, "20.83.81.164", 443, "ESTABLISHED"),
        conn(2, "0.0.0.0", 9050, "0.0.0.0", 0, "CLOSED")])  # not listening: no signal
    assert "Tor relay" in sig["suspicious_port"].reason
    assert "suspicious_port" not in signals(
        P(2, "y.exe"), pid=2,
        connections=[conn(2, "0.0.0.0", 9050, "0.0.0.0", 0, "CLOSED"),
                     conn(2, "10.0.2.15", 1, "20.83.81.164", 443, "ESTABLISHED")])


# --- 32-bit heap, ransomware command lines ---------------------------------------------

def test_32bit_heap_is_not_shellcode():
    # EMET_Agent.exe on 32-bit Windows 7: heap signature at offset 0x8
    r = InjectedRegion(1760, "EMET_Agent.exe", 0x3EF0000, 0x3F2FFFF, "PAGE_EXECUTE_READWRITE",
                       hexdump="1b 97 33 8a f5 7b 00 01 ee ff ee ff 00 00 00 00")
    assert "injected_code" not in signals(P(1760, "EMET_Agent.exe"), pid=1760, regions=[r])


@pytest.mark.parametrize("cmd,label", [
    ("vssadmin delete shadows /all /quiet", "shadow copy deletion"),
    ("wmic shadowcopy delete", "shadow copy deletion"),
    ("wbadmin delete catalog -quiet", "shadow copy deletion"),
    ("bcdedit /set {default} recoveryenabled No", "boot recovery disabled"),
    ("icacls . /grant Everyone:F /T /C /Q", "everyone granted full access"),
])
def test_ransomware_preparation_cmdlines(cmd, label):
    p = P(1, "cmd.exe")
    p.cmdline = cmd
    assert label in signals(p, pid=1)["suspicious_cmdline"].evidence["matched"]
