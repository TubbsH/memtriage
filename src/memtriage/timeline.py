"""Timeline export for Plaso and Timesketch, and merging with a Plaso timeline.

memtriage turns a case into timestamped events (process starts and exits, network
connections, the capture time of the image), with each flagged process's score,
severity, reasons and tags attached, and writes them as:

- ``jsonl``: Timesketch JSONL (``message``, ``datetime``, ``timestamp_desc`` plus fields,
  and Plaso's microsecond ``timestamp`` so rows sort the same way Plaso's do), or
- ``l2tcsv``: Plaso's classic CSV (``psort -o l2tcsv``), to sort and merge with Plaso
  output in spreadsheets and existing scripts.

``merge_events`` folds in a Plaso timeline exported with ``psort -o json_line`` (or any
Timesketch JSONL) so disk and memory events land in one chronological timeline.

Everything here except the timestamps came out of the memory image, so CSV cells that
a spreadsheet would treat as a formula (``= + - @``) are neutralized.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path

from memtriage.pipeline import LoadedCase
from memtriage.scoring import severity

SOURCE = "memtriage"
L2T_FIELDS = ["date", "time", "timezone", "MACB", "source", "sourcetype", "type", "user",
              "host", "short", "desc", "version", "filename", "inode", "notes", "format",
              "extra"]


# --- time handling ----------------------------------------------------------------------

def parse_time(value) -> datetime | None:
    """Volatility's ISO strings ("2021-07-14T19:22:02+00:00", "... 19:22:38+00:00")."""
    if not value:
        return None
    text = str(value).strip().replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def to_micros(dt: datetime) -> int:
    return int(dt.timestamp() * 1_000_000)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


# --- events from a case -------------------------------------------------------------------

def _event(dt: datetime, desc: str, message: str, data_type: str, **fields) -> dict:
    return {"datetime": iso(dt), "timestamp": to_micros(dt), "timestamp_desc": desc,
            "message": message, "data_type": data_type, "source": SOURCE,
            **{k: v for k, v in fields.items() if v is not None and v != [] and v != ""}}


def case_events(loaded: LoadedCase) -> list[dict]:
    """Every timestamped fact in the case, oldest first."""
    snap, config = loaded.snapshot, loaded.config
    image = Path(loaded.manifest.get("image", {}).get("path", "")).name or loaded.root.name
    findings = {f.process.pid: f for f in loaded.scores.findings}
    events: list[dict] = []

    def flags(pid: int) -> dict:
        f = findings.get(pid)
        if not f or f.score == 0:
            return {"memtriage_score": f.score if f else 0, "memtriage_severity": "none"}
        sev = severity(f.score, config)
        tags = ["memtriage", f"memtriage_{sev}"]
        for s in f.signals:
            if s.id == "yara_match":
                tags.append(f"yara:{s.evidence.get('rule')}")
        return {"memtriage_score": f.score, "memtriage_severity": sev,
                "memtriage_reasons": [s.reason for s in f.signals],
                "memtriage_rules": sorted({s.id for s in f.signals}), "tag": tags}

    for p in snap.processes.values():
        base = {"pid": p.pid, "ppid": p.ppid, "process_name": p.name,
                "path": p.audit_path or p.path, "command_line": p.cmdline,
                "memory_image": image, **flags(p.pid)}
        sev = base["memtriage_severity"]
        marker = f" [memtriage {sev.upper()} {base['memtriage_score']}]" if sev != "none" else ""
        started = parse_time(p.create_time)
        if started:
            msg = f"Process started: {p.name} (PID {p.pid}, parent {p.ppid})"
            if p.cmdline:
                msg += f": {p.cmdline}"
            events.append(_event(started, "Process Creation Time", msg + marker,
                                 "memtriage:process:start", **base))
        ended = parse_time(p.exit_time)
        if ended:
            events.append(_event(ended, "Process Exit Time",
                                 f"Process exited: {p.name} (PID {p.pid}){marker}",
                                 "memtriage:process:exit", **base))

    for c in snap.connections:
        created = parse_time(c.created)
        if not created:
            continue
        owner = snap.processes.get(c.pid)
        name = owner.name if owner else (c.owner or "unknown process")
        events.append(_event(
            created, "Connection Creation Time",
            f"{c.proto} {c.local_addr}:{c.local_port} -> {c.foreign_addr}:{c.foreign_port} "
            f"{c.state or ''} by {name} (PID {c.pid})".replace("  ", " "),
            "memtriage:network:connection", pid=c.pid, process_name=name, protocol=c.proto,
            local=f"{c.local_addr}:{c.local_port}",
            remote=f"{c.foreign_addr}:{c.foreign_port}", state=c.state,
            external=c.is_external, memory_image=image,
            **(flags(c.pid) if c.pid in findings else {})))

    flagged_runs = {(sf.evidence.get("key"), sf.evidence.get("name")): sf
                    for sf in loaded.scores.system if sf.id == "autostart_run_key"}
    for a in snap.autostarts:
        written = parse_time(a.last_write)
        if not written:
            continue
        sf = flagged_runs.get((a.key, a.name))
        extra = {}
        if sf:
            sev = severity(sf.weight, config)
            extra = {"memtriage_severity": sev, "memtriage_reasons": [sf.reason],
                     "tag": ["memtriage", f"memtriage_{sev}", "persistence"]}
        events.append(_event(
            written, "Registry Key Last Written",
            f"Autostart value '{a.name}' in {a.key}: {a.data}"
            + (f" [memtriage {extra['memtriage_severity'].upper()}]" if sf else ""),
            "memtriage:registry:autostart", key=a.key, value_name=a.name, value_data=a.data,
            memory_image=image, **extra))

    flagged_tasks = {sf.evidence.get("task"): sf for sf in loaded.scores.system
                     if sf.id in ("suspicious_task", "baseline_new_task")}
    for t in snap.tasks:
        sf = flagged_tasks.get(t.name)
        extra = {}
        if sf:
            sev = severity(sf.weight, config)
            extra = {"memtriage_severity": sev, "memtriage_reasons": [sf.reason],
                     "tag": ["memtriage", f"memtriage_{sev}", "persistence"]}
        runs = f": {t.command}" if t.command else ""
        for when, desc, what in ((t.created, "Creation Time", "created"),
                                 (t.last_run, "Last Run Time", "last ran")):
            ts = parse_time(when)
            if ts:
                events.append(_event(
                    ts, desc, f"Scheduled task '{t.name}' {what}{runs}"
                    + (f" [memtriage {extra['memtriage_severity'].upper()}]" if sf else ""),
                    "memtriage:task", task=t.name, trigger=t.trigger, action=t.command,
                    memory_image=image, **extra))

    try:
        rows = json.loads((loaded.root / "raw" / "info.json").read_text("utf-8"))
        captured = parse_time({r.get("Variable"): r.get("Value") for r in rows}
                              .get("SystemTime"))
    except (OSError, ValueError):
        captured = None
    if captured:
        flagged = sum(1 for f in loaded.scores.findings if f.score > 0)
        events.append(_event(captured, "Memory Capture Time",
                             f"Memory image captured: {image} ({flagged} processes flagged by "
                             f"memtriage)", "memtriage:image:capture", memory_image=image,
                             tag=["memtriage"]))

    events.sort(key=lambda ev: ev["timestamp"])
    return events


# --- reading a Plaso / Timesketch timeline ---------------------------------------------------

def read_timeline(path: Path) -> Iterator[dict]:
    """Events from a Plaso ``psort -o json_line`` export or a Timesketch JSONL file,
    normalized to have ``datetime``, ``timestamp`` (microseconds) and ``timestamp_desc``.
    Lines that aren't events or have no usable time are skipped."""
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            if ev.get("__container_type__") not in (None, "event"):
                continue
            micros = ev.get("timestamp")
            if isinstance(micros, (int, float)) and not isinstance(micros, bool):
                dt = datetime.fromtimestamp(micros / 1_000_000, tz=UTC)
            else:
                dt = parse_time(ev.get("datetime"))
            if dt is None:
                continue
            ev = {k: v for k, v in ev.items() if not k.startswith("__")}
            ev["datetime"] = iso(dt)
            ev["timestamp"] = to_micros(dt)
            ev.setdefault("timestamp_desc", "Time")
            ev.setdefault("message", ev.get("display_name") or ev.get("data_type") or "")
            ev.setdefault("source", "plaso" if "parser" in ev or "data_type" in ev else "import")
            yield ev


def merge_events(*sources: Iterable[dict]) -> list[dict]:
    merged = [ev for src in sources for ev in src]
    merged.sort(key=lambda ev: ev["timestamp"])
    return merged


# --- writers -----------------------------------------------------------------------------

def write_jsonl(events: Iterable[dict], out: Path) -> int:
    n = 0
    with Path(out).open("w", encoding="utf-8", newline="\n") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False, default=str) + "\n")
            n += 1
    return n


def safe_cell(value) -> str:
    """Neutralize spreadsheet formulas: text from a memory image is attacker-controlled."""
    text = "" if value is None else str(value)
    if text == "-" or _PLAIN_NUMBER.fullmatch(text):  # l2tcsv's empty marker, numbers
        return text
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


_PLAIN_NUMBER = re.compile(r"[-+]?\d+(\.\d+)?")


_MACB = {"Process Creation Time": "...B", "Connection Creation Time": "...B"}


def l2t_row(ev: dict) -> dict:
    dt = datetime.fromtimestamp(ev["timestamp"] / 1_000_000, tz=UTC)
    skip = {"datetime", "timestamp", "timestamp_desc", "message", "source", "data_type"}
    extra = "; ".join(f"{k}: {v if not isinstance(v, list) else ', '.join(map(str, v))}"
                      for k, v in ev.items() if k not in skip)
    row = {
        "date": dt.strftime("%m/%d/%Y"), "time": dt.strftime("%H:%M:%S"), "timezone": "UTC",
        "MACB": _MACB.get(ev.get("timestamp_desc"), "...."),
        "source": "MEMORY" if ev.get("source") == SOURCE else str(ev.get("source", "")).upper(),
        "sourcetype": str(ev.get("data_type", "")), "type": ev.get("timestamp_desc", ""),
        "user": ev.get("username", "-"), "host": ev.get("hostname", "-"),
        "short": str(ev.get("message", ""))[:120], "desc": ev.get("message", ""),
        "version": "2", "filename": ev.get("memory_image") or ev.get("filename", "-"),
        "inode": ev.get("inode", "-"), "notes": ", ".join(ev.get("tag", [])) or "-",
        "format": ev.get("parser", SOURCE), "extra": extra or "-",
    }
    return {k: safe_cell(v) for k, v in row.items()}


def write_l2tcsv(events: Iterable[dict], out: Path) -> int:
    n = 0
    with Path(out).open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=L2T_FIELDS)
        writer.writeheader()
        for ev in events:
            writer.writerow(l2t_row(ev))
            n += 1
    return n


def l2tcsv_text(events: Iterable[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=L2T_FIELDS)
    writer.writeheader()
    for ev in events:
        writer.writerow(l2t_row(ev))
    return buf.getvalue()


def export_timeline(loaded: LoadedCase, out: Path, fmt: str | None = None,
                    merge: Iterable[Path] = ()) -> tuple[int, int]:
    """Write the case's events (plus any merged timelines) to ``out``. The format comes
    from ``fmt`` or the file extension (.csv -> l2tcsv, otherwise JSONL). Returns
    (memtriage events, total events written)."""
    ours = case_events(loaded)
    events = merge_events(ours, *(read_timeline(p) for p in merge)) if merge else ours
    fmt = fmt or ("l2tcsv" if Path(out).suffix.lower() == ".csv" else "jsonl")
    total = write_l2tcsv(events, out) if fmt == "l2tcsv" else write_jsonl(events, out)
    return len(ours), total
