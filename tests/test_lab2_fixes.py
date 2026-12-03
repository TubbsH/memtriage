"""False positives found on MemLabs Lab 2 (Windows 7 SP1 x64, a KeePass + Chrome machine)
when it was compared with a Lab 1 baseline."""

from memtriage.baseline import Baseline, diff
from memtriage.models import InjectedRegion, Module, Process, Snapshot
from memtriage.scoring import readable_name, score_snapshot

OK = {k: True for k in ("pslist", "psscan", "pstree", "malfind", "ldrmodules", "baseline")}
NET = "\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll"


def keepass(with_clr=True):
    p = Process(pid=3008, ppid=1, name="KeePass.exe", sources={"pslist", "psscan"},
                audit_path="\\Device\\HarddiskVolume2\\Program Files (x86)\\KeePass\\KeePass.exe")
    mods = [Module(3008, "KeePass.exe", 0x400000, True, True, True,
                   "\\Program Files (x86)\\KeePass\\KeePass.exe"),
            # generated serialization assembly: mapped by .NET, in no loader list
            Module(3008, "KeePass.exe", 0x10000000, False, False, False,
                   "\\Program Files (x86)\\KeePass\\KeePass.XmlSerializers.dll")]
    if with_clr:
        mods.append(Module(3008, "KeePass.exe", 0x7fe00000, True, True, True, NET))
    rwx = InjectedRegion(pid=3008, process="KeePass.exe", start=0x7fffff10000,
                         end=0x7fffff20000, protection="PAGE_EXECUTE_READWRITE",
                         hexdump="d8 ff ff ff ff ff ff ff 00 00 00 00 00 00 00 00")
    return p, mods, [rwx]


def ids(snap):
    return {f.process.pid: {s.id for s in f.signals} for f in score_snapshot(snap).findings}


def test_dotnet_jit_and_assemblies_are_not_injection():
    p, mods, regions = keepass()
    snap = Snapshot(processes={p.pid: p}, modules=mods, regions=regions, plugin_ok=dict(OK))
    assert not ids(snap)[3008] & {"injected_code", "unlinked_module"}


def test_same_memory_without_dotnet_still_flags():
    p, mods, regions = keepass(with_clr=False)
    snap = Snapshot(processes={p.pid: p}, modules=mods, regions=regions, plugin_ok=dict(OK))
    assert {"injected_code", "unlinked_module"} <= ids(snap)[3008]


def test_dotnet_partial_unlinking_still_counts():
    p, mods, _regions = keepass()
    mods.append(Module(3008, "KeePass.exe", 0x20000000, True, False, True,
                       "\\Users\\x\\AppData\\evil.dll"))       # removed from one list
    snap = Snapshot(processes={p.pid: p}, modules=mods, plugin_ok=dict(OK))
    assert "unlinked_module" in ids(snap)[3008]


def test_unreadable_psscan_name_is_not_a_hidden_process():
    assert readable_name("explorer.exe") and not readable_name("ycy�y�y")
    junk = Process(pid=2588, ppid=None, name="ycy�y�y", sources={"psscan"})
    real = Process(pid=2600, ppid=None, name="evil.exe", sources={"psscan"})
    found = ids(Snapshot(processes={2588: junk, 2600: real}, plugin_ok=dict(OK)))
    assert "hidden_process" not in found[2588] and "hidden_process" in found[2600]


def test_new_parent_ignores_reused_parent_pid():
    # explorer's real parent (userinit) exited; WmiApSrv later got its PID
    explorer = Process(pid=1064, ppid=2004, name="explorer.exe", sources={"pslist"},
                       create_time="2019-12-14T10:00:00+00:00")
    wmi = Process(pid=2004, ppid=4, name="WmiApSrv.exe", sources={"pslist"},
                  create_time="2019-12-14T10:30:00+00:00")
    snap = Snapshot(processes={1064: explorer, 2004: wmi}, plugin_ok=dict(OK))
    base = Baseline(processes={"explorer.exe": set(), "wmiapsrv.exe": set()})
    snap.baseline, snap.baseline_diff = base, diff(snap, base)
    assert snap.baseline_diff.new_parents                       # listed in the Baseline tab
    assert "new_parent" not in ids(snap)[1064]                  # but not scored


def test_new_windows_dlls_are_listed_not_scored():
    p = Process(pid=928, ppid=1, name="wmpnetwk.exe", sources={"pslist"})
    mods = [Module(928, "wmpnetwk.exe", 1, True, True, True, "\\Windows\\System32\\advapi32.dll"),
            Module(928, "wmpnetwk.exe", 2, True, True, True,
                   "\\Program Files\\Internet Explorer\\ieproxy.dll")]
    snap = Snapshot(processes={928: p}, modules=mods, plugin_ok=dict(OK))
    base = Baseline(processes={"wmpnetwk.exe": set()}, modules={"wmpnetwk.exe": set()})
    snap.baseline, snap.baseline_diff = base, diff(snap, base)
    assert len(snap.baseline_diff.new_modules[928]) == 2
    sig = next(s for f in score_snapshot(snap).findings for s in f.signals
               if s.id == "new_module")
    assert "ieproxy.dll" in sig.reason and "advapi32" not in sig.reason
