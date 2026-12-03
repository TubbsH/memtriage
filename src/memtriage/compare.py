"""Case comparison: put two analyzed cases side by side.

Two uses:

- **Two machines in one incident.** Which indicators do they share (the same extracted
  program, import hash, outside IP, mutex, YARA rule or malware family)? Shared
  indicators tie the machines to one intrusion; the second machine's other findings
  show what else happened there.
- **One machine at two times** (before and after cleanup, or before and after an
  incident). Which findings are new, gone, stronger or weaker, and which programs,
  services, autostart entries and listening ports appeared or disappeared?

Nothing is re-scored: each case keeps its own scores. Processes are matched by name
(PIDs differ between images), so "svchost.exe" means the highest-scoring svchost in each.
Unlike a baseline, neither side is assumed to be clean.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from memtriage import __version__
from memtriage.baseline import (
    DYNAMIC_PORTS_FROM,
    _os,
    image_path,
    norm,
    norm_command,
    os_label,
)
from memtriage.scoring import name_key, severity

# Indicator kinds, in the order they are shown.
KINDS = {
    "family": "Malware family",
    "sha256": "File SHA-256",
    "imphash": "Import hash",
    "yara": "YARA rule",
    "mutex": "Mutex",
    "ip": "Outside IP",
    "autostart": "Autostart program",
    "task": "Scheduled task",
    "command": "Typed command",
}


@dataclass
class Indicator:
    kind: str
    value: str
    where_a: list[str] = field(default_factory=list)  # "name (PID n)"
    where_b: list[str] = field(default_factory=list)

    @property
    def shared(self) -> bool:
        return bool(self.where_a and self.where_b)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value, "a": self.where_a,
                "b": self.where_b}


@dataclass
class FindingRow:
    """One process name flagged in at least one of the cases."""
    name: str
    score_a: int | None    # None: no process of that name ran there
    score_b: int | None
    pid_a: int | None = None
    pid_b: int | None = None
    signals_a: list[str] = field(default_factory=list)  # rule ids
    signals_b: list[str] = field(default_factory=list)

    @property
    def change(self) -> str:
        a, b = self.score_a or 0, self.score_b or 0
        if not a and b:
            return "new"
        if a and not b:
            return "gone"
        if b > a:
            return "stronger"
        if b < a:
            return "weaker"
        return "same"

    @property
    def new_signals(self) -> list[str]:
        return [s for s in self.signals_b if s not in self.signals_a]

    @property
    def gone_signals(self) -> list[str]:
        return [s for s in self.signals_a if s not in self.signals_b]

    def to_dict(self) -> dict:
        return {"name": self.name, "change": self.change, "a": {
            "score": self.score_a, "pid": self.pid_a, "signals": self.signals_a},
            "b": {"score": self.score_b, "pid": self.pid_b, "signals": self.signals_b}}


@dataclass
class Changes:
    """Things in only one of the two cases (``a`` = only in A, ``b`` = only in B)."""
    a: list[str] = field(default_factory=list)
    b: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"only_a": self.a, "only_b": self.b}


@dataclass
class Comparison:
    label_a: str
    label_b: str
    case_a: str
    case_b: str
    os_a: str
    os_b: str
    flagged_a: int
    flagged_b: int
    processes_a: int
    processes_b: int
    os_mismatch: str | None = None
    notes: list[str] = field(default_factory=list)  # what could not be compared fairly
    findings: list[FindingRow] = field(default_factory=list)
    indicators: list[Indicator] = field(default_factory=list)
    programs: Changes = field(default_factory=Changes)
    services: Changes = field(default_factory=Changes)
    autostarts: Changes = field(default_factory=Changes)
    listeners: Changes = field(default_factory=Changes)
    tasks: Changes = field(default_factory=Changes)
    commands: Changes = field(default_factory=Changes)

    @property
    def shared(self) -> list[Indicator]:
        return [i for i in self.indicators if i.shared]

    def findings_by(self, change: str) -> list[FindingRow]:
        return [f for f in self.findings if f.change == change]

    def summary(self) -> str:
        parts = [f"{len(self.shared)} shared indicator(s)"]
        for change in ("new", "gone", "stronger", "weaker", "same"):
            n = len(self.findings_by(change))
            if n:
                parts.append(f"{n} {change} finding(s)")
        return ", ".join(parts)

    def to_dict(self) -> dict:
        return {
            "format": "memtriage-comparison", "memtriage": __version__,
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "a": {"label": self.label_a, "case": self.case_a, "os": self.os_a,
                  "processes": self.processes_a, "flagged": self.flagged_a},
            "b": {"label": self.label_b, "case": self.case_b, "os": self.os_b,
                  "processes": self.processes_b, "flagged": self.flagged_b},
            "os_mismatch": self.os_mismatch, "notes": self.notes,
            "findings": [f.to_dict() for f in self.findings],
            "indicators": [i.to_dict() for i in self.indicators],
            "programs": self.programs.to_dict(), "services": self.services.to_dict(),
            "autostarts": self.autostarts.to_dict(),
            "listeners": self.listeners.to_dict(), "tasks": self.tasks.to_dict(),
            "commands": self.commands.to_dict()}


# --- collecting --------------------------------------------------------------------------
def _who(proc) -> str:
    return f"{proc.name} (PID {proc.pid})"


def _families(finding) -> set[str]:
    from memtriage.stix import _families as fams
    out = set(fams(finding))
    for s in finding.signals:  # VirusTotal's popular threat label
        if s.id == "reputation" and s.evidence.get("label"):
            out.add(str(s.evidence["label"]))
    return out


def indicators_of(loaded, min_score: int = 1) -> dict[tuple[str, str], list[str]]:
    """Indicators of the case's flagged processes: (kind, value) -> where they were seen.

    Only processes scoring at least ``min_score`` count, so ordinary Windows activity
    (update servers, system mutexes) doesn't make every pair of machines look related.
    """
    snap, out = loaded.snapshot, {}

    def add(kind, value, proc):
        if value:
            who = proc if isinstance(proc, str) else _who(proc)
            where = out.setdefault((kind, str(value)), [])
            if who not in where:
                where.append(who)

    flagged = [f for f in loaded.scores.findings if f.score >= min_score]
    flagged_pids = {f.process.pid for f in flagged}
    # Mutexes that unflagged processes hold too are ordinary system ones.
    common_mutexes = {m.name.lower() for m in snap.mutexes if m.pid not in flagged_pids}
    for f in flagged:
        p = f.process
        for fam in _families(f):
            add("family", fam, p)
        for fa in snap.files_for(p.pid):
            add("sha256", fa.sha256, p)
            add("imphash", fa.imphash, p)
            for m in (fa.yara or {}).get("matches") or []:
                add("yara", m.get("rule") if isinstance(m, dict) else m, p)
        for s in f.signals:
            if s.id == "yara_match":
                add("yara", s.evidence.get("rule"), p)
            elif s.id == "known_mutex":
                for m in s.evidence.get("mutexes") or []:
                    add("mutex", m, p)
        for m in snap.mutexes_for(p.pid):
            if m.name and m.name.lower() not in common_mutexes:
                add("mutex", m.name, p)
        for c in snap.connections_for(p.pid):
            if c.is_external:
                add("ip", (c.foreign_addr or "").strip("[]"), p)
    # Run values and services already flagged as suspicious persistence
    for sf in loaded.scores.system:
        ev = sf.evidence
        if sf.id == "autostart_run_key":
            add("autostart", norm(ev.get("program") or ev.get("data")),
                f"Run value '{ev.get('name')}'")
        elif sf.id == "suspicious_task":
            add("task", ev.get("task"), "flagged scheduled task")
            if ev.get("program"):
                add("autostart", norm(ev.get("program")), f"task '{ev.get('task')}'")
        elif sf.id == "console_command":
            add("command", (ev.get("command") or "").strip(),
                f"typed into {ev.get('application') or 'a console'} "
                f"(console PID {ev.get('host_pid')})")
        elif sf.id == "suspicious_service":
            add("autostart", norm_command(ev.get("binary") or ev.get("binary_registry")),
                f"service '{ev.get('service')}'")
    return out


def _best(loaded) -> dict[str, tuple]:
    """Process name key -> (score, pid, signal ids, display name) of its top instance."""
    best: dict[str, tuple] = {}
    for f in loaded.scores.findings:
        k = name_key(f.process.name)
        if k not in best or f.score > best[k][0]:
            best[k] = (f.score, f.process.pid, list(dict.fromkeys(s.id for s in f.signals)),
                       f.process.name)
    return best


def _programs(snap) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for p in snap.processes.values():
        out.setdefault(name_key(p.name), set()).add(image_path(p) or p.name)
    return out


def _services(snap) -> dict[str, tuple[str, str]]:
    """Service name (lower case) -> (name, program). The program may be unknown ("")."""
    out = {}
    for s in snap.services:
        prog = norm_command(s.binary or s.binary_registry)
        if s.name and (s.name.lower() not in out or prog):
            out[s.name.lower()] = (s.name, prog)
    return out


def _service_changes(sa: dict, sb: dict) -> Changes:
    """A service in one case only, or with a different program in each. An unknown
    program (not recorded in memory) isn't a difference."""
    def line(entry, changed=False):
        name, prog = entry
        return f"{name}: {prog or '(program unknown)'}" + (" (program differs)"
                                                           if changed else "")
    ch = Changes()
    for key in sorted(set(sa) | set(sb)):
        if key not in sb:
            ch.a.append(line(sa[key]))
        elif key not in sa:
            ch.b.append(line(sb[key]))
        else:
            pa, pb = sa[key][1], sb[key][1]
            if pa and pb and pa != pb and not pa.startswith("\\driver\\") \
                    and not pb.startswith("\\driver\\"):
                ch.a.append(line(sa[key], True))
                ch.b.append(line(sb[key], True))
    return ch


def _autostarts(snap) -> set[str]:
    return {f"{a.name}: {norm_command(a.data)}  ({norm(a.key)})" for a in snap.autostarts}


def _listeners(snap) -> set[str]:
    names = {pid: p.name for pid, p in snap.processes.items()}
    return {f"{c.owner or names.get(c.pid) or '?'}: {c.proto} {c.local_port}"
            for c in snap.connections
            if (c.state or "").upper() == "LISTENING" and c.local_port is not None
            and 0 < int(c.local_port) < DYNAMIC_PORTS_FROM}


def _tasks(snap) -> set[str]:
    return {t.name + (f": {norm_command(t.command)}" if t.command else "")
            for t in snap.tasks}


def _commands(snap) -> set[str]:
    return {f"{c.application or '?'}: {c.command.strip()}" for c in snap.commands
            if c.command.strip()}


def _changes(a: set[str], b: set[str]) -> Changes:
    return Changes(sorted(a - b, key=str.lower), sorted(b - a, key=str.lower))


# What each system-wide comparison needs from Volatility.
_NEEDS = {"services": ("svcscan",), "autostarts": ("runkeys_machine", "runkeys_user"),
          "listeners": ("netscan",), "tasks": ("schtasks",), "commands": ("cmdhistory",)}


def compare(a, b, label_a: str | None = None, label_b: str | None = None,
            min_score: int = 1) -> Comparison:
    """Compare two loaded cases (:class:`memtriage.pipeline.LoadedCase`)."""
    os_a, os_b = _os(a.root), _os(b.root)
    comp = Comparison(
        label_a=label_a or a.root.name, label_b=label_b or b.root.name,
        case_a=str(a.root), case_b=str(b.root), os_a=os_label(os_a), os_b=os_label(os_b),
        flagged_a=sum(1 for f in a.scores.findings if f.score > 0),
        flagged_b=sum(1 for f in b.scores.findings if f.score > 0),
        processes_a=len(a.snapshot.processes), processes_b=len(b.snapshot.processes))
    keys = ("NtMajorVersion", "NtMinorVersion", "Is64Bit")
    if os_a and os_b and any(str(os_a.get(k)) != str(os_b.get(k)) for k in keys):
        comp.os_mismatch = (f"{comp.label_a} is {comp.os_a} but {comp.label_b} is "
                            f"{comp.os_b}: programs, services and DLLs differ for that "
                            "reason alone.")

    # A category one case never collected would show everything as added or removed.
    ok_a, ok_b = a.snapshot.plugin_ok, b.snapshot.plugin_ok
    usable = {}
    for what, plugins in _NEEDS.items():
        missing = [lab for lab, ok in ((comp.label_a, ok_a), (comp.label_b, ok_b))
                   if not all(ok.get(pl) for pl in plugins)]
        usable[what] = not missing
        if missing:
            comp.notes.append(f"{what.capitalize()} not compared: {', '.join(missing)} "
                              f"has no {'/'.join(plugins)} results.")
    only_a = sorted(set(a.scores.skipped_rules) - set(b.scores.skipped_rules))
    only_b = sorted(set(b.scores.skipped_rules) - set(a.scores.skipped_rules))
    for lab, rules in ((comp.label_a, only_a), (comp.label_b, only_b)):
        if rules:
            comp.notes.append(f"Rules not checked in {lab} only (scores may differ for "
                              f"that reason): {', '.join(rules)}.")

    # findings, matched by process name
    best_a, best_b = _best(a), _best(b)
    for k in sorted(set(best_a) | set(best_b)):
        ra, rb = best_a.get(k), best_b.get(k)
        if not ((ra and ra[0] > 0) or (rb and rb[0] > 0)):
            continue
        comp.findings.append(FindingRow(
            name=(rb or ra)[3], score_a=ra[0] if ra else None, score_b=rb[0] if rb else None,
            pid_a=ra[1] if ra else None, pid_b=rb[1] if rb else None,
            signals_a=ra[2] if ra else [], signals_b=rb[2] if rb else []))
    order = {"new": 0, "stronger": 1, "same": 2, "weaker": 3, "gone": 4}
    comp.findings.sort(key=lambda r: (order[r.change],
                                      -max(r.score_a or 0, r.score_b or 0), r.name.lower()))

    # indicators: shared first, then by kind
    ind_a, ind_b = indicators_of(a, min_score), indicators_of(b, min_score)
    kinds = list(KINDS)
    for kind, value in set(ind_a) | set(ind_b):
        comp.indicators.append(Indicator(kind, value, ind_a.get((kind, value), []),
                                         ind_b.get((kind, value), [])))
    comp.indicators.sort(key=lambda i: (not i.shared, kinds.index(i.kind)
                                        if i.kind in kinds else 99, i.value.lower()))

    # programs: a name in one only, or the same name from a different folder
    pa, pb = _programs(a.snapshot), _programs(b.snapshot)
    only_a = {path for n, paths in pa.items() for path in paths
              if n not in pb or path not in pb[n]}
    only_b = {path for n, paths in pb.items() for path in paths
              if n not in pa or path not in pa[n]}
    comp.programs = Changes(sorted(only_a), sorted(only_b))
    if usable["services"]:
        comp.services = _service_changes(_services(a.snapshot), _services(b.snapshot))
    if usable["autostarts"]:
        comp.autostarts = _changes(_autostarts(a.snapshot), _autostarts(b.snapshot))
    if usable["listeners"]:
        comp.listeners = _changes(_listeners(a.snapshot), _listeners(b.snapshot))
    if usable["tasks"]:
        comp.tasks = _changes(_tasks(a.snapshot), _tasks(b.snapshot))
    if usable["commands"]:
        comp.commands = _changes(_commands(a.snapshot), _commands(b.snapshot))
    return comp


def compare_cases(root_a, root_b, config: dict | None = None, **kwargs) -> Comparison:
    from memtriage.pipeline import load_case
    # Each case's own scores, without a baseline either may be set to compare with, so
    # both sides are scored the same way.
    a = load_case(Path(root_a), config, use_baseline=False, write=False)
    b = load_case(Path(root_b), config, use_baseline=False, write=False)
    return compare(a, b, **kwargs)


def write_json(comp: Comparison, out: Path) -> Path:
    out = Path(out)
    out.write_text(json.dumps(comp.to_dict(), indent=1), encoding="utf-8")
    return out


# --- HTML report --------------------------------------------------------------------------
def build_html(comp: Comparison, config: dict | None = None) -> str:
    """A self-contained HTML page (no scripts, no remote loads). Every value from the
    images is escaped."""
    from memtriage.report import SEV_COLORS, e

    config = config or {}
    a, b = e(comp.label_a), e(comp.label_b)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    def score(value):
        if value is None:
            return '<span class="muted">not running</span>'
        sev = severity(value, config) if config else ("none" if not value else "low")
        color = SEV_COLORS.get(sev, SEV_COLORS["none"])
        return f'<b style="color:{color}">{value}</b>' if value else "0"

    out = [f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>memtriage comparison: {a} vs {b}</title>
<style>
body {{ font-family: "Segoe UI", Arial, sans-serif; font-size: 10pt; color: #1d232b;
        margin: 24px auto; max-width: 1050px; line-height: 1.4; }}
h1 {{ font-size: 20pt; margin: 0 0 4px 0; }}
h2 {{ font-size: 14pt; margin: 24px 0 8px 0; border-bottom: 2px solid #1d232b; }}
.muted {{ color: #5d6670; }}
.mono {{ font-family: Consolas, "Cascadia Mono", monospace; font-size: 9pt;
         word-break: break-all; }}
table {{ border-collapse: collapse; width: 100%; margin: 4px 0 10px 0; }}
th {{ text-align: left; background-color: #eef1f4; padding: 4px 6px;
      border-bottom: 1px solid #c9cfd6; font-weight: 600; }}
td {{ padding: 4px 6px; border-bottom: 1px solid #e3e7eb; vertical-align: top; }}
.num {{ text-align: right; }}
.note {{ background-color: #fff8e1; border-left: 4px solid #b7950b; padding: 6px 10px; }}
</style></head><body>
<h1>Comparison: {a} vs {b}</h1>
<p class="muted">Generated {e(now)} by memtriage {e(__version__)}</p>
<table>
<tr><th></th><th>A: {a}</th><th>B: {b}</th></tr>
<tr><td>Case</td><td class="mono">{e(comp.case_a)}</td><td class="mono">{e(comp.case_b)}</td></tr>
<tr><td>Windows</td><td>{e(comp.os_a)}</td><td>{e(comp.os_b)}</td></tr>
<tr><td>Processes flagged</td><td>{comp.flagged_a} of {comp.processes_a}</td>
<td>{comp.flagged_b} of {comp.processes_b}</td></tr>
</table>
<p>{e(comp.summary())}.</p>"""]
    for note in ([comp.os_mismatch] if comp.os_mismatch else []) + comp.notes:
        out.append(f'<p class="note">{e(note)}</p>')

    shared = comp.shared
    out.append(f"<h2>Shared indicators ({len(shared)})</h2>")
    if shared:
        out.append("<p>Seen in flagged processes on both. Shared indicators tie the two "
                   "cases to the same malware or intrusion.</p>")
        out.append(f"<table><tr><th>Kind</th><th>Value</th><th>In {a}</th>"
                   f"<th>In {b}</th></tr>")
        for i in shared:
            out.append(f"<tr><td>{e(KINDS.get(i.kind, i.kind))}</td>"
                       f'<td class="mono">{e(i.value)}</td>'
                       f"<td>{e(', '.join(i.where_a))}</td><td>{e(', '.join(i.where_b))}"
                       "</td></tr>")
        out.append("</table>")
    else:
        out.append("<p>No indicator of a flagged process appears in both cases.</p>")

    out.append(f"<h2>Findings ({len(comp.findings)})</h2>")
    if comp.findings:
        out.append("<p>Processes are matched by name; each side shows its highest-scoring "
                   "process of that name.</p>")
        out.append(f'<table><tr><th>Process</th><th>Change</th><th class="num">{a}</th>'
                   f'<th class="num">{b}</th><th>Signals</th></tr>')
        for r in comp.findings:
            sig = []
            if r.new_signals and r.score_a is not None:
                sig.append("new: " + ", ".join(r.new_signals))
            if r.gone_signals and r.score_b is not None:
                sig.append("gone: " + ", ".join(r.gone_signals))
            if not sig:
                sig.append(", ".join(r.signals_b or r.signals_a))
            out.append(f"<tr><td>{e(r.name)}</td><td>{e(r.change)}</td>"
                       f'<td class="num">{score(r.score_a)}</td>'
                       f'<td class="num">{score(r.score_b)}</td>'
                       f'<td class="mono">{e("; ".join(sig))}</td></tr>')
        out.append("</table>")

    for title, ch in (("Programs", comp.programs), ("Services", comp.services),
                      ("Autostart entries", comp.autostarts),
                      ("Listening ports", comp.listeners),
                      ("Scheduled tasks", comp.tasks), ("Typed commands", comp.commands)):
        out.append(f"<h2>{title}: {len(ch.a)} only in {a}, {len(ch.b)} only in {b}</h2>")
        for label, rows in ((f"Only in {a}", ch.a), (f"Only in {b}", ch.b)):
            if rows:
                out.append(f"<p><b>{label}</b></p><table>")
                out.extend(f'<tr><td class="mono">{e(r)}</td></tr>' for r in rows)
                out.append("</table>")

    others = [i for i in comp.indicators if not i.shared]
    if others:
        out.append(f"<h2>Indicators in one case only ({len(others)})</h2>")
        out.append("<table><tr><th>Kind</th><th>Value</th><th>Seen in</th></tr>")
        for i in others:
            side = (f"{comp.label_a}: {', '.join(i.where_a)}" if i.where_a else
                    f"{comp.label_b}: {', '.join(i.where_b)}")
            out.append(f"<tr><td>{e(KINDS.get(i.kind, i.kind))}</td>"
                       f'<td class="mono">{e(i.value)}</td><td>{e(side)}</td></tr>')
        out.append("</table>")
    out.append("</body></html>")
    return "\n".join(out)


def write_html(comp: Comparison, out: Path, config: dict | None = None) -> Path:
    out = Path(out)
    out.write_text(build_html(comp, config), encoding="utf-8")
    return out
