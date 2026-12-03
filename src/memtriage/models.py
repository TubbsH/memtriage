"""Common data model shared by parsers, the scoring engine and the web UI.

Parsers fill a ``Snapshot``: everything memtriage learned from one memory image, already
normalized (ints are ints, absent values are ``None``) so later stages never touch raw
Volatility rows.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Process:
    pid: int
    ppid: int | None
    name: str
    offset: int | None = None
    create_time: str | None = None
    exit_time: str | None = None
    threads: int | None = None
    handles: int | None = None
    session_id: int | None = None
    wow64: bool | None = None
    cmdline: str | None = None
    path: str | None = None  # executable path from the PEB (pstree "Path")
    audit_path: str | None = None  # kernel's record of the image path (pstree "Audit")
    # Which plugins saw this process ("pslist", "psscan", ...). A process seen only by
    # psscan is unlinked from the active process list, a classic hiding signal.
    sources: set[str] = field(default_factory=set)

    @property
    def exited(self) -> bool:
        return self.exit_time is not None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["sources"] = sorted(self.sources)
        return data


@dataclass
class InjectedRegion:
    """A malfind hit: private, executable memory not backed by a file on disk."""

    pid: int
    process: str
    start: int
    end: int
    protection: str
    tag: str | None = None
    private: bool | None = None
    commit_charge: int | None = None
    notes: str | None = None  # "MZ header", "PE header", "Function prologue" or None
    hexdump: str | None = None  # first bytes, space-separated hex
    dump_file: str | None = None  # path relative to the case root, if dumped

    @property
    def size(self) -> int:
        return self.end - self.start + 1

    @property
    def has_pe_header(self) -> bool:
        return (self.notes or "").startswith("MZ") or (self.hexdump or "").startswith("4d 5a")


@dataclass
class ExtractedExecutable:
    """A process's executable image, extracted from memory (``windows.pslist --dump``)."""

    pid: int
    process: str
    base: int | None
    dump_file: str | None  # path relative to the case root


@dataclass
class Module:
    """One ldrmodules row: a mapped image and whether each PEB loader list knows about it."""

    pid: int
    process: str
    base: int
    in_load: bool | None
    in_init: bool | None
    in_mem: bool | None
    mapped_path: str | None

    @property
    def is_exe(self) -> bool:
        return (self.mapped_path or "").lower().endswith(".exe")

    @property
    def unlinked(self) -> bool:
        """Missing from the load or memory list. (InInit is legitimately False for the
        process's own .exe, so it only counts for DLLs.)"""
        if self.in_load is False or self.in_mem is False:
            return True
        return self.in_init is False and not self.is_exe


@dataclass
class Connection:
    proto: str
    local_addr: str | None
    local_port: int | None
    foreign_addr: str | None
    foreign_port: int | None
    state: str | None
    pid: int | None
    owner: str | None
    created: str | None = None

    @property
    def is_external(self) -> bool:
        """True when the remote end is a routable address (not local, private or unset)."""
        addr = (self.foreign_addr or "").strip()
        if addr in ("", "*", "0.0.0.0", "::", "::1") or addr.startswith("127."):
            return False
        if addr.startswith(("10.", "192.168.", "169.254.", "fe80", "fc", "fd")):
            return False
        if addr.startswith("172."):
            try:
                return not 16 <= int(addr.split(".")[1]) <= 31
            except (IndexError, ValueError):
                return True
        return True


@dataclass
class HollowingNote:
    """One hollowprocesses finding, e.g. PEB image base not matching the section base."""

    pid: int
    process: str
    note: str


@dataclass
class Masquerade:
    """pebmasquerade: the names a process gives for itself in the kernel and the PEB."""

    pid: int
    eprocess_name: str | None
    audit_name: str | None
    peb_path: str | None
    path_spoofed: bool
    cmdline_spoofed: bool


@dataclass
class Ghosting:
    """processghosting: process image whose file is deleted or pending deletion."""

    pid: int
    process: str
    base: int | None
    file_object: int | None
    delete_pending: bool
    delete_on_close: bool
    path: str | None


@dataclass
class HandleRef:
    """A handle a process holds: to a named mutex ("Mutant"), or to another process."""

    pid: int
    process: str
    kind: str                   # "Mutant" or "Process"
    name: str                   # mutex name, or the target process name
    access: int | None = None   # granted access mask
    target_pid: int | None = None


@dataclass
class Service:
    name: str
    display: str | None
    state: str | None
    start: str | None
    pid: int | None
    binary: str | None
    binary_registry: str | None
    dll: str | None
    type: str | None = None


@dataclass
class AutostartEntry:
    """One value under a Run / RunOnce key: launches ``data`` at boot or logon."""

    key: str                    # full key path as Volatility shows it
    name: str
    data: str
    last_write: str | None = None
    user_hive: bool = False     # NTUSER.DAT (per user) vs the machine's SOFTWARE hive


@dataclass
class ConsoleCommand:
    """A command typed into a console window, from the console host's history."""

    pid: int                    # console host (conhost.exe)
    host: str
    application: str            # the program the history belongs to, e.g. cmd.exe
    slot: int                   # position in the history buffer
    command: str


@dataclass
class ScheduledTask:
    r"""One task from the registry's task cache. Windows 7 keeps a task's program in a
    file under System32\Tasks, not in the registry, so ``action`` is empty there."""

    name: str
    key: str | None = None      # task GUID
    enabled: bool | None = None
    trigger: str | None = None  # "Logon", "Time", ... plus details when recorded
    action_type: str | None = None
    action: str | None = None   # program, for an Exec action
    arguments: str | None = None
    working_dir: str | None = None
    principal: str | None = None
    created: str | None = None
    last_run: str | None = None
    last_success: str | None = None

    @property
    def command(self) -> str:
        return " ".join(x for x in (self.action, self.arguments) if x)


@dataclass
class Snapshot:
    """Everything parsed from one case, grouped so scoring can look things up by PID."""

    processes: dict[int, Process] = field(default_factory=dict)
    regions: list[InjectedRegion] = field(default_factory=list)
    modules: list[Module] = field(default_factory=list)
    connections: list[Connection] = field(default_factory=list)
    hollowing: list[HollowingNote] = field(default_factory=list)
    masquerades: list[Masquerade] = field(default_factory=list)
    ghosting: list[Ghosting] = field(default_factory=list)
    executables: list[ExtractedExecutable] = field(default_factory=list)
    files: list = field(default_factory=list)  # memtriage.fileinfo.FileAnalysis
    mutexes: list[HandleRef] = field(default_factory=list)
    process_handles: list[HandleRef] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    autostarts: list[AutostartEntry] = field(default_factory=list)
    commands: list[ConsoleCommand] = field(default_factory=list)
    tasks: list[ScheduledTask] = field(default_factory=list)
    # plugin key -> did it run successfully. Lets scoring tell "clean" from "not checked".
    plugin_ok: dict[str, bool] = field(default_factory=dict)
    # memtriage.baseline.Baseline / .Diff when the case is compared with a baseline
    baseline: object | None = None
    baseline_diff: object | None = None
    # memtriage.iocs.IndicatorSet / its Hits when the case is checked against lists
    iocs: object | None = None
    ioc_hits: list = field(default_factory=list)

    def regions_for(self, pid: int) -> list[InjectedRegion]:
        return [r for r in self.regions if r.pid == pid]

    def mutexes_for(self, pid: int) -> list[HandleRef]:
        return [m for m in self.mutexes if m.pid == pid]

    def files_for(self, pid: int) -> list:
        return [f for f in self.files if f.pid == pid]

    def executables_for(self, pid: int) -> list[ExtractedExecutable]:
        return [e for e in self.executables if e.pid == pid]

    def modules_for(self, pid: int) -> list[Module]:
        return [m for m in self.modules if m.pid == pid]

    def connections_for(self, pid: int) -> list[Connection]:
        return [c for c in self.connections if c.pid == pid]

    def hollowing_for(self, pid: int) -> list[HollowingNote]:
        return [h for h in self.hollowing if h.pid == pid]

    def children_of(self, pid: int) -> list[Process]:
        return [p for p in self.processes.values() if p.ppid == pid and p.pid != pid]

    def to_dict(self) -> dict:
        return {
            "plugin_ok": self.plugin_ok,
            "processes": [p.to_dict() for p in sorted(self.processes.values(),
                                                      key=lambda p: p.pid)],
            "regions": [asdict(r) for r in self.regions],
            "modules": [asdict(m) for m in self.modules],
            "connections": [asdict(c) for c in self.connections],
            "hollowing": [asdict(h) for h in self.hollowing],
            "masquerades": [asdict(m) for m in self.masquerades],
            "ghosting": [asdict(g) for g in self.ghosting],
            "executables": [asdict(e) for e in self.executables],
            "mutexes": [asdict(m) for m in self.mutexes],
            "services": [asdict(s) for s in self.services],
            "autostarts": [asdict(a) for a in self.autostarts],
            "commands": [asdict(c) for c in self.commands],
            "tasks": [asdict(t) for t in self.tasks],
            # facts only; strings and imports stay in case/analysis/ (they can be large)
            "files": [{"file": f.file, "pid": f.pid, "kind": f.kind, "size": f.size,
                       "sha256": f.sha256, "is_pe": f.is_pe, "arch": f.arch,
                       "imports": len(f.imports), "strings": len(f.strings),
                       "ghidra": bool(f.ghidra)} for f in self.files],
        }


@dataclass
class Signal:
    """One piece of evidence that raises a process's suspicion score."""

    id: str
    weight: int
    reason: str
    evidence: dict = field(default_factory=dict)
    attack: list[str] = field(default_factory=list)  # MITRE ATT&CK technique IDs


@dataclass
class ProcessFinding:
    process: Process
    signals: list[Signal] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(s.weight for s in self.signals))

    def to_dict(self) -> dict:
        return {
            "process": self.process.to_dict(),
            "score": self.score,
            "signals": [asdict(s) for s in self.signals],
        }
