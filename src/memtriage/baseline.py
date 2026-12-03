"""Baseline diff: compare a memory image with known-clean images of the same kind of machine.

A *baseline* is a small JSON fingerprint of one or more clean images (a company's standard
"gold" build, or a few healthy machines): which programs run and from where, who starts
them, which DLLs each program loads, services, autostart (Run/RunOnce) entries, listening
ports, and the signals memtriage raised on the clean machine anyway.

Compared with a baseline, a suspect image's differences stand out:

- signals a clean machine also raises (a JIT region in svchost, say) are discounted, so
  normal noise stops competing with real findings;
- new programs, DLLs a familiar program never loaded before, and new listening ports
  become low-weight signals;
- new services and autostart entries become system findings.

Paths are compared case-insensitively without drive letters, with environment variables
expanded and user names generalized (``\\users\\*\\``), so the same software on different
machines or user accounts matches.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from memtriage import __version__

FORMAT = "memtriage-baseline"
VERSION = 1

_ENV = {"%systemroot%": "\\windows", "%windir%": "\\windows",
        "%programfiles%": "\\program files", "%programfiles(x86)%": "\\program files (x86)",
        "%programdata%": "\\programdata", "%systemdrive%": ""}
_USER = re.compile(r"\\users\\[^\\]+\\")
_DEVICE = re.compile(r"^\\device\\harddiskvolume\d+", re.IGNORECASE)
# Mapped files that aren't code: fonts, language resources, type libraries.
_NOT_CODE = (".mui", ".fon", ".ttf", ".ttc", ".nls", ".tlb", ".dat", ".db", ".mun")
# Windows hands out listening ports from this number up at random (RPC, for example), so
# they differ on every boot and say nothing.
DYNAMIC_PORTS_FROM = 49152
# ldrmodules lists every mapped image; these extensions are code a process runs.
_CODE = (".dll", ".exe", ".drv", ".cpl", ".ocx", ".sys", ".ax", ".ime")


def norm(path: str | None) -> str:
    """Comparable form of a Windows path: lower case, no drive or device, environment
    variables expanded, user profile names replaced by ``*``."""
    if not path:
        return ""
    p = path.strip().strip('"').lower().replace("/", "\\")
    for var, value in _ENV.items():
        if p.startswith(var):
            p = value + p[len(var):]
    p = _DEVICE.sub("", p)
    for prefix in ("\\??\\", "\\\\?\\"):
        p = p.removeprefix(prefix)
    if len(p) > 1 and p[1] == ":":
        p = p[2:]
    if p.startswith("\\systemroot\\"):
        p = "\\windows\\" + p[len("\\systemroot\\"):]
    elif p.startswith(("system32\\", "syswow64\\")):  # service paths relative to Windows
        p = "\\windows\\" + p
    return _USER.sub("\\\\users\\\\*\\\\", p)


def norm_command(command: str | None) -> str:
    """A service binary or Run value: its program path (arguments are dropped, since they
    often carry per-machine values)."""
    from memtriage.scoring import program_path
    return norm(program_path(command) or command)


def _name(name: str | None) -> str:
    return (name or "").strip().lower()


def image_path(proc) -> str:
    return norm(proc.audit_path or proc.path)


def is_code(path: str) -> bool:
    return path.endswith(_CODE) and not path.endswith(_NOT_CODE)


def signal_key(rule_id: str, proc_name: str, evidence: dict) -> str:
    """What makes a signal "the same" on two machines: the rule, the process name and,
    for rules about specific things, that thing."""
    ev = evidence or {}
    detail = ""
    if rule_id == "unlinked_module":
        detail = ",".join(sorted(_name(m.get("path") if isinstance(m, dict) else m)
                                 .rsplit("\\", 1)[-1] for m in ev.get("modules") or []))
    elif rule_id == "suspicious_cmdline":
        detail = ",".join(sorted(ev.get("matched") or []))
    elif rule_id == "file_capabilities":
        detail = ev.get("capability", "")
    elif rule_id == "file_iocs":
        detail = ev.get("indicator", "")
    elif rule_id == "yara_match":
        detail = ev.get("rule", "")
    return f"{rule_id}|{_name(proc_name)}|{detail}"


def _os(case_root: Path) -> dict:
    try:
        rows = json.loads((Path(case_root) / "raw" / "info.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    info = {r.get("Variable"): r.get("Value") for r in rows if isinstance(r, dict)}
    return {k: info.get(k) for k in ("NtMajorVersion", "NtMinorVersion", "NTBuildLab",
                                     "Is64Bit", "MachineType") if info.get(k) is not None}


def os_label(os_info: dict) -> str:
    if not os_info:
        return "unknown Windows"
    build = (os_info.get("NTBuildLab") or "").split(".")[0]
    bits = "64-bit" if str(os_info.get("Is64Bit")).lower() == "true" else "32-bit"
    return (f"Windows NT {os_info.get('NtMajorVersion', '?')}."
            f"{os_info.get('NtMinorVersion', '?')} build {build or '?'} {bits}")


@dataclass
class Baseline:
    sources: list[dict] = field(default_factory=list)
    os: dict = field(default_factory=dict)
    processes: dict[str, set[str]] = field(default_factory=dict)  # name -> image paths
    parents: set[tuple[str, str]] = field(default_factory=set)    # (child, parent)
    modules: dict[str, set[str]] = field(default_factory=dict)    # process name -> DLLs
    services: dict[str, str] = field(default_factory=dict)        # name -> program path
    autostarts: set[tuple[str, str, str]] = field(default_factory=set)  # key, value, prog
    listeners: set[tuple[str, str, int]] = field(default_factory=set)   # proc, proto, port
    # scheduled task name (lower case) -> program ("" when not recorded, as on Windows 7).
    # None: a baseline made before memtriage read scheduled tasks.
    tasks: dict[str, str] | None = field(default_factory=dict)
    signals: set[str] = field(default_factory=set)
    path: str | None = None  # where it was loaded from

    # --- building ------------------------------------------------------------------------
    def add_case(self, loaded) -> None:
        snap = loaded.snapshot
        info = _os(loaded.root)
        if not self.os:
            self.os = info
        self.sources.append({"image": loaded.manifest.get("image", {}).get("path"),
                             "case": str(loaded.root), "os": os_label(info),
                             "processes": len(snap.processes)})
        for p in snap.processes.values():
            n = _name(p.name)
            self.processes.setdefault(n, set())
            path = image_path(p)
            if path:
                self.processes[n].add(path)
            parent = snap.processes.get(p.ppid) if p.ppid is not None else None
            if parent:
                self.parents.add((n, _name(parent.name)))
        names = {pid: _name(p.name) for pid, p in snap.processes.items()}
        for m in snap.modules:
            path = norm(m.mapped_path)
            if path and is_code(path) and m.pid in names:
                self.modules.setdefault(names[m.pid], set()).add(path)
        for s in snap.services:
            self.services[_name(s.name)] = norm_command(s.binary or s.binary_registry)
        for a in snap.autostarts:
            self.autostarts.add((norm(a.key), _name(a.name), norm_command(a.data)))
        if self.tasks is not None and loaded.snapshot.plugin_ok.get("schtasks", False):
            for t in snap.tasks:
                self.tasks[_name(t.name)] = norm_command(t.command) if t.command else ""
        elif not snap.plugin_ok.get("schtasks", False):
            self.tasks = None  # this clean case never collected tasks: don't judge them
        for c in snap.connections:
            if (c.state or "").upper() == "LISTENING" and c.local_port is not None:
                self.listeners.add((_name(c.owner or names.get(c.pid)), c.proto or "",
                                    int(c.local_port)))
        for f in loaded.scores.findings:
            for s in f.signals:
                if s.evidence.get("baseline"):
                    continue
                self.signals.add(signal_key(s.id, f.process.name, s.evidence))

    # --- (de)serialization ------------------------------------------------------------------
    def to_dict(self) -> dict:
        return {"format": FORMAT, "version": VERSION, "memtriage": __version__,
                "created": datetime.now(UTC).isoformat(timespec="seconds"),
                "sources": self.sources, "os": self.os,
                "processes": {k: sorted(v) for k, v in sorted(self.processes.items())},
                "parents": sorted(list(p) for p in self.parents),
                "modules": {k: sorted(v) for k, v in sorted(self.modules.items())},
                "services": dict(sorted(self.services.items())),
                "autostarts": sorted(list(a) for a in self.autostarts),
                "listeners": sorted(list(x) for x in self.listeners),
                "tasks": dict(sorted(self.tasks.items())) if self.tasks is not None else None,
                "signals": sorted(self.signals)}

    @classmethod
    def from_dict(cls, data: dict, path: str | None = None) -> Baseline:
        if data.get("format") != FORMAT:
            raise ValueError("not a memtriage baseline file")
        if int(data.get("version", 0)) > VERSION:
            raise ValueError("this baseline was made by a newer memtriage")
        return cls(sources=data.get("sources") or [], os=data.get("os") or {},
                   processes={k: set(v) for k, v in (data.get("processes") or {}).items()},
                   parents={tuple(p) for p in data.get("parents") or []},
                   modules={k: set(v) for k, v in (data.get("modules") or {}).items()},
                   services=dict(data.get("services") or {}),
                   autostarts={tuple(a) for a in data.get("autostarts") or []},
                   listeners={(a, b, int(c)) for a, b, c in data.get("listeners") or []},
                   signals=set(data.get("signals") or []),
                   tasks=dict(data["tasks"]) if data.get("tasks") is not None else None,
                   path=path)

    def save(self, out: Path) -> Path:
        out = Path(out)
        out.write_text(json.dumps(self.to_dict(), indent=1), encoding="utf-8")
        return out

    def summary(self) -> str:
        return (f"{len(self.sources)} image(s), {os_label(self.os)}: "
                f"{len(self.processes)} program names, "
                f"{sum(len(v) for v in self.modules.values()):,} program/DLL pairs, "
                f"{len(self.services)} services, {len(self.autostarts)} autostart entries, "
                f"{len(self.listeners)} listening ports, "
                + (f"{len(self.tasks)} scheduled tasks, " if self.tasks is not None else "")
                + f"{len(self.signals)} known signals")


def create(case_roots, config: dict | None = None) -> Baseline:
    """A baseline from one or more clean case folders."""
    from memtriage.pipeline import load_case
    base = Baseline()
    for root in case_roots:
        base.add_case(load_case(Path(root), config, use_baseline=False, write=False))
    return base


def load(source: str | Path, config: dict | None = None) -> Baseline:
    """A saved baseline (.json) or, for convenience, a clean case folder."""
    source = Path(source)
    if source.is_dir():
        base = create([source], config)
        base.path = str(source)
        return base
    data = json.loads(source.read_text(encoding="utf-8"))
    return Baseline.from_dict(data, str(source))


@dataclass
class Diff:
    """What a snapshot has that the baseline doesn't."""
    os_mismatch: str | None = None
    new_processes: list[tuple[int, str, str]] = field(default_factory=list)  # pid, name, path
    new_parents: list[tuple[int, str, str]] = field(default_factory=list)    # pid, name, parent
    new_modules: dict[int, list[str]] = field(default_factory=dict)          # pid -> DLLs
    new_services: list[tuple[str, str, bool]] = field(default_factory=list)  # name, prog, changed
    new_autostarts: list = field(default_factory=list)                       # AutostartEntry
    new_listeners: list[tuple[int, str, str, int]] = field(default_factory=list)
    new_tasks: list = field(default_factory=list)                            # ScheduledTask

    @property
    def total(self) -> int:
        return (len(self.new_processes) + len(self.new_parents) +
                sum(len(v) for v in self.new_modules.values()) + len(self.new_services) +
                len(self.new_autostarts) + len(self.new_listeners) + len(self.new_tasks))

    def counts(self) -> dict[str, int]:
        return {"programs": len(self.new_processes), "parent/child pairs": len(
            self.new_parents), "DLLs": sum(len(v) for v in self.new_modules.values()),
            "services": len(self.new_services), "autostart entries": len(self.new_autostarts),
            "listening ports": len(self.new_listeners),
            "scheduled tasks": len(self.new_tasks)}


def diff(snap, base: Baseline, case_root: Path | None = None) -> Diff:
    d = Diff()
    if case_root is not None and base.os:
        mine = _os(case_root)
        keys = ("NtMajorVersion", "NtMinorVersion", "Is64Bit")
        if mine and any(str(mine.get(k)) != str(base.os.get(k)) for k in keys):
            d.os_mismatch = (f"The baseline is {os_label(base.os)} but this image is "
                             f"{os_label(mine)}: expect many differences that mean nothing.")
    names = {pid: _name(p.name) for pid, p in snap.processes.items()}
    for pid, p in sorted(snap.processes.items()):
        n = names[pid]
        path = image_path(p)
        known = base.processes.get(n)
        if known is None or (path and known and path not in known):
            d.new_processes.append((pid, p.name, path or "(path unknown)"))
        parent = snap.processes.get(p.ppid) if p.ppid is not None else None
        if parent and known is not None and (n, names[parent.pid]) not in base.parents:
            d.new_parents.append((pid, p.name, parent.name))
    seen: dict[int, set[str]] = {}
    for m in snap.modules:
        path = norm(m.mapped_path)
        n = names.get(m.pid)
        if not path or not is_code(path) or n is None or n not in base.modules:
            continue  # a process the baseline never ran is reported as a new program
        if path not in base.modules[n] and path != image_path(snap.processes[m.pid]):
            seen.setdefault(m.pid, set()).add(path)
    d.new_modules = {pid: sorted(v) for pid, v in sorted(seen.items())}
    for s in snap.services:
        prog = norm_command(s.binary or s.binary_registry)
        old = base.services.get(_name(s.name))
        if old is None:
            d.new_services.append((s.name, prog, False))
        elif prog and old and prog != old and not prog.startswith("\\driver\\"):
            d.new_services.append((s.name, prog, True))
    for a in snap.autostarts:
        if (norm(a.key), _name(a.name), norm_command(a.data)) not in base.autostarts:
            d.new_autostarts.append(a)
    for c in snap.connections:
        if ((c.state or "").upper() != "LISTENING" or c.local_port is None
                or not 0 < int(c.local_port) < DYNAMIC_PORTS_FROM):
            continue
        owner = _name(c.owner or names.get(c.pid))
        key = (owner, c.proto or "", int(c.local_port))
        if key not in base.listeners and (c.pid or 0, owner, c.proto or "", int(
                c.local_port)) not in d.new_listeners:
            d.new_listeners.append((c.pid or 0, owner, c.proto or "", int(c.local_port)))
    if base.tasks is not None and snap.plugin_ok.get("schtasks", False):
        for t in snap.tasks:
            known = base.tasks.get(_name(t.name))
            prog = norm_command(t.command) if t.command else ""
            if known is None or (prog and known and prog != known):
                d.new_tasks.append(t)
    return d
