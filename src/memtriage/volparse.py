"""Turn raw Volatility JSON rows (``case/raw/<key>.json``) into a ``Snapshot``.

Each parser takes already-flattened rows and is tolerant: a row missing its required
fields is skipped rather than aborting the whole case, because one odd row from a
damaged image should not hide everything else.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from memtriage.models import (
    AutostartEntry,
    Connection,
    ConsoleCommand,
    ExtractedExecutable,
    Ghosting,
    HandleRef,
    HollowingNote,
    InjectedRegion,
    Masquerade,
    Module,
    Process,
    ScheduledTask,
    Service,
    Snapshot,
)
from memtriage.volrunner import RUNKEY_PLUGINS

# Values Volatility prints for "no data" in string columns.
_ABSENT = {"", "N/A", "-", "Disabled", "Error outputting to file"}


def load_rows(path: Path) -> list[dict]:
    """Load a plugin's JSON output, flattening tree output (``__children``) into one list."""
    if not path.exists():
        return []
    rows = json.loads(path.read_text(encoding="utf-8"))
    return list(flatten(rows))


def flatten(rows: Iterable[dict]) -> Iterator[dict]:
    for row in rows:
        children = row.get("__children") or []
        yield {k: v for k, v in row.items() if k != "__children"}
        yield from flatten(children)


def _int(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        text = str(value).strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def _str(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return None if text in _ABSENT else text


def _bool(value) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    return None


# --- processes -------------------------------------------------------------------------

def _process_from_row(row: dict, source: str) -> Process | None:
    pid = _int(row.get("PID"))
    if pid is None:
        return None
    return Process(
        pid=pid,
        ppid=_int(row.get("PPID")),
        name=_str(row.get("ImageFileName")) or "",
        offset=_int(row.get("Offset(V)", row.get("Offset(P)"))),
        create_time=_str(row.get("CreateTime")),
        exit_time=_str(row.get("ExitTime")),
        threads=_int(row.get("Threads")),
        handles=_int(row.get("Handles")),
        session_id=_int(row.get("SessionId")),
        wow64=_bool(row.get("Wow64")),
        sources={source},
    )


def parse_processes(pslist: Iterable[dict], psscan: Iterable[dict] = (),
                    pstree: Iterable[dict] = (), cmdline: Iterable[dict] = ()
                    ) -> dict[int, Process]:
    """Merge the process plugins into one table keyed by PID.

    pslist is authoritative for the fields it reports; psscan adds processes pslist
    missed (hidden or exited) and marks the ones it also saw; pstree contributes the
    image path and audit path; cmdline fills the command line.
    """
    processes: dict[int, Process] = {}
    for row in pslist:
        proc = _process_from_row(row, "pslist")
        if proc:
            processes[proc.pid] = proc

    for row in psscan:
        proc = _process_from_row(row, "psscan")
        if not proc:
            continue
        if proc.pid in processes:
            processes[proc.pid].sources.add("psscan")
        else:
            processes[proc.pid] = proc

    for row in pstree:
        pid = _int(row.get("PID"))
        proc = processes.get(pid)
        if proc is None:
            continue
        proc.path = proc.path or _str(row.get("Path"))
        proc.audit_path = proc.audit_path or _str(row.get("Audit"))
        proc.cmdline = proc.cmdline or _str(row.get("Cmd"))

    for row in cmdline:
        proc = processes.get(_int(row.get("PID")))
        args = _str(row.get("Args"))
        if proc is not None and args:
            proc.cmdline = args  # cmdline plugin wins over pstree's copy

    return processes


# --- evidence plugins ------------------------------------------------------------------

def dump_path(case_root: Path | None, file_output) -> str | None:
    """``dumps/<name>`` for a file a plugin says it wrote, if it is still there (raw or
    quarantined). ``case_root`` None skips the existence check."""
    name = _str(file_output)
    if not name:
        return None
    rel = f"dumps/{Path(name).name}"
    if case_root is None or (case_root / rel).exists():
        return rel
    if (case_root / "quarantine" / f"{Path(name).name}.mtq").exists():
        return rel
    return None


_EXE_BASE = re.compile(r"\.(0x[0-9a-fA-F]+)\.dmp$")


def parse_executables(rows: Iterable[dict], case_root: Path | None = None
                      ) -> list[ExtractedExecutable]:
    """``windows.pslist --dump`` rows: one extracted executable per process."""
    out, seen = [], set()
    for row in rows:
        pid = _int(row.get("PID"))
        rel = dump_path(case_root, row.get("File output"))
        if pid is None or rel is None or (pid, rel) in seen:
            continue
        seen.add((pid, rel))
        m = _EXE_BASE.search(rel)
        out.append(ExtractedExecutable(pid=pid, process=_str(row.get("ImageFileName")) or "",
                                       base=int(m.group(1), 16) if m else None,
                                       dump_file=rel))
    return out


def parse_malfind(rows: Iterable[dict], case_root: Path | None = None) -> list[InjectedRegion]:
    regions = []
    for row in rows:
        pid, start, end = _int(row.get("PID")), _int(row.get("Start VPN")), _int(row.get("End VPN"))
        if pid is None or start is None or end is None:
            continue
        dump_rel = dump_path(case_root, row.get("File output"))
        hexdump = _str(row.get("Hexdump"))
        regions.append(InjectedRegion(
            pid=pid,
            process=_str(row.get("Process")) or "",
            start=start,
            end=end,
            protection=_str(row.get("Protection")) or "",
            tag=_str(row.get("Tag")),
            private=_bool(row.get("PrivateMemory")),
            commit_charge=_int(row.get("CommitCharge")),
            notes=_str(row.get("Notes")),
            hexdump=hexdump[:191] if hexdump else None,  # first 64 bytes is plenty
            dump_file=dump_rel,
        ))
    return regions


def parse_ldrmodules(rows: Iterable[dict]) -> list[Module]:
    modules = []
    for row in rows:
        pid, base = _int(row.get("Pid", row.get("PID"))), _int(row.get("Base"))
        if pid is None or base is None:
            continue
        modules.append(Module(
            pid=pid,
            process=_str(row.get("Process")) or "",
            base=base,
            in_load=_bool(row.get("InLoad")),
            in_init=_bool(row.get("InInit")),
            in_mem=_bool(row.get("InMem")),
            mapped_path=_str(row.get("MappedPath")),
        ))
    return modules


def parse_netscan(rows: Iterable[dict]) -> list[Connection]:
    conns = []
    for row in rows:
        proto = _str(row.get("Proto"))
        if not proto:
            continue
        conns.append(Connection(
            proto=proto,
            local_addr=_str(row.get("LocalAddr")),
            local_port=_int(row.get("LocalPort")),
            foreign_addr=_str(row.get("ForeignAddr")),
            foreign_port=_int(row.get("ForeignPort")),
            state=_str(row.get("State")),
            pid=_int(row.get("PID")),
            owner=_str(row.get("Owner")),
            created=_str(row.get("Created")),
        ))
    return conns


def parse_hollowprocesses(rows: Iterable[dict]) -> list[HollowingNote]:
    notes = []
    for row in rows:
        pid, note = _int(row.get("PID")), _str(row.get("Notes"))
        if pid is None or not note:
            continue
        notes.append(HollowingNote(pid=pid, process=_str(row.get("Process")) or "", note=note))
    return notes


def parse_pebmasquerade(rows: Iterable[dict]) -> list[Masquerade]:
    out = []
    for row in rows:
        pid = _int(row.get("PID"))
        if pid is None:
            continue
        out.append(Masquerade(
            pid=pid,
            eprocess_name=_str(row.get("EPROCESS_ImageFileName")),
            audit_name=_str(row.get("EPROCESS_SeAudit_ImageFileName")),
            peb_path=_str(row.get("PEB_ImageFilePath")),
            path_spoofed=bool(_bool(row.get("PEB_ImageFilePath_Spoofed"))),
            cmdline_spoofed=bool(_bool(row.get("PEB_CommandLine_Spoofed"))),
        ))
    return out


def parse_processghosting(rows: Iterable[dict]) -> list[Ghosting]:
    out = []
    for row in rows:
        pid = _int(row.get("PID"))
        if pid is None:
            continue
        out.append(Ghosting(
            pid=pid,
            process=_str(row.get("Process")) or "",
            base=_int(row.get("Base")),
            file_object=_int(row.get("FILE_OBJECT")),
            delete_pending=bool(_bool(row.get("DeletePending"))),
            delete_on_close=bool(_bool(row.get("DeleteOnClose"))),
            path=_str(row.get("Path")),
        ))
    return out


# --- whole case ------------------------------------------------------------------------

def build_processes(raw_dir: Path) -> dict[int, Process]:
    return parse_processes(
        load_rows(raw_dir / "pslist.json"),
        load_rows(raw_dir / "psscan.json"),
        load_rows(raw_dir / "pstree.json"),
        load_rows(raw_dir / "cmdline.json"),
    )


_TARGET = re.compile(r"^(?P<name>.*?) Pid (?P<pid>\d+)$")


def parse_handles(rows: Iterable[dict]) -> tuple[list[HandleRef], list[HandleRef]]:
    """(named mutexes, handles to other processes). Other handle types are not kept."""
    mutexes, procs = [], []
    for row in rows:
        pid, kind, name = _int(row.get("PID")), _str(row.get("Type")), _str(row.get("Name"))
        if pid is None or not name:
            continue
        process = _str(row.get("Process")) or ""
        if kind == "Mutant":
            mutexes.append(HandleRef(pid, process, "Mutant", name, _int(row.get("GrantedAccess"))))
        elif kind == "Process":
            m = _TARGET.match(name)
            target, target_pid = (m.group("name"), int(m.group("pid"))) if m else (name, None)
            if target_pid == pid:
                continue  # a process's handle to itself
            procs.append(HandleRef(pid, process, "Process", target,
                                   _int(row.get("GrantedAccess")), target_pid))
    return mutexes, procs


def parse_svcscan(rows: Iterable[dict]) -> list[Service]:
    out, seen = [], set()
    for row in rows:
        name = _str(row.get("Name"))
        if not name or name in seen:  # svcscan can report a service record twice
            continue
        seen.add(name)
        out.append(Service(name=name, display=_str(row.get("Display")),
                           state=_str(row.get("State")), start=_str(row.get("Start")),
                           pid=_int(row.get("PID")), binary=_str(row.get("Binary")),
                           binary_registry=_str(row.get("Binary (Registry)")),
                           dll=_str(row.get("Dll")), type=_str(row.get("Type"))))
    return out


def parse_runkeys(rows: Iterable[dict]) -> list[AutostartEntry]:
    """Values under Run/RunOnce keys (key rows themselves are skipped)."""
    out, seen = [], set()
    for row in rows:
        name, kind = _str(row.get("Name")), _str(row.get("Type"))
        if not name or kind in (None, "Key"):
            continue
        key = str(row.get("Key") or "")
        data = str(row.get("Data") or "").strip()
        ident = (key.lower(), name.lower(), data)
        if ident in seen:
            continue
        seen.add(ident)
        out.append(AutostartEntry(key=key, name=name, data=data,
                                  last_write=_str(row.get("Last Write Time")),
                                  user_hive="ntuser.dat" in key.lower()))
    return out


def parse_cmdhistory(rows: Iterable[dict]) -> list[ConsoleCommand]:
    out, seen = [], set()
    for row in flatten(rows):
        command = row.get("Command")
        pid = _int(row.get("PID"))
        if command is None or pid is None:
            continue
        ident = (pid, _int(row.get("History")), _int(row.get("Slot")))
        if ident in seen:
            continue
        seen.add(ident)
        out.append(ConsoleCommand(pid=pid, host=_str(row.get("Process")) or "conhost.exe",
                                  application=_str(row.get("Application")) or "",
                                  slot=_int(row.get("Slot")) or 0, command=str(command)))
    return out


def parse_schtasks(rows: Iterable[dict]) -> list[ScheduledTask]:
    """windows.registry.scheduled_tasks: one row per task, trigger and action. Rows of the
    same task and action are merged, their triggers joined ("Logon; Time")."""
    out: dict[tuple, ScheduledTask] = {}
    for row in flatten(rows):
        name = _str(row.get("Task Name"))
        if not name:
            continue
        kind, desc = _str(row.get("Trigger Type")), _str(row.get("Trigger Description"))
        if kind and desc and desc.lower().startswith(kind.lower()):
            kind = None  # "Logon" + "Logon trigger": the description says it already
        trigger = ": ".join(x for x in (kind, desc) if x)
        action, args = _str(row.get("Action")), _str(row.get("Action Arguments"))
        ident = (_str(row.get("Key Name")), name, action, args)
        task = out.get(ident)
        if task is None:
            task = out[ident] = ScheduledTask(
                name=name, key=ident[0], enabled=_bool(row.get("Enabled")),
                action_type=_str(row.get("Action Type")), action=action, arguments=args,
                working_dir=_str(row.get("Working Directory")),
                principal=_str(row.get("Principal ID")) or _str(row.get("Action Context")),
                created=_str(row.get("Creation Time")),
                last_run=_str(row.get("Last Run Time")),
                last_success=_str(row.get("Last Successful Run Time")))
        if trigger and trigger not in (task.trigger or "").split("; "):
            task.trigger = f"{task.trigger}; {trigger}" if task.trigger else trigger
    return list(out.values())


def _load_file_analyses(case_root: Path) -> list:
    from memtriage.fileinfo import load_all
    return load_all(case_root)


def build_snapshot(case_root: Path, plugin_ok: dict[str, bool] | None = None) -> Snapshot:
    """Parse every plugin output in ``case_root/raw`` into one ``Snapshot``."""
    raw = Path(case_root) / "raw"
    if plugin_ok is None:
        plugin_ok = {p.stem: True for p in raw.glob("*.json")}
    handles = parse_handles(load_rows(raw / "handles.json"))
    return Snapshot(
        processes=build_processes(raw),
        regions=parse_malfind(load_rows(raw / "malfind.json"), case_root=Path(case_root)),
        modules=parse_ldrmodules(load_rows(raw / "ldrmodules.json")),
        connections=parse_netscan(load_rows(raw / "netscan.json")),
        hollowing=parse_hollowprocesses(load_rows(raw / "hollowprocesses.json")),
        masquerades=parse_pebmasquerade(load_rows(raw / "pebmasquerade.json")),
        ghosting=parse_processghosting(load_rows(raw / "processghosting.json")),
        executables=parse_executables(load_rows(raw / "executables.json"),
                                      case_root=Path(case_root)),
        files=_load_file_analyses(Path(case_root)),
        mutexes=handles[0],
        process_handles=handles[1],
        services=parse_svcscan(load_rows(raw / "svcscan.json")),
        autostarts=parse_runkeys(row for key in RUNKEY_PLUGINS
                                 for row in load_rows(raw / f"{key}.json")),
        commands=parse_cmdhistory(load_rows(raw / "cmdhistory.json")),
        tasks=parse_schtasks(load_rows(raw / "schtasks.json")),
        plugin_ok=plugin_ok,
    )
