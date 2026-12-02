"""Turn raw Volatility JSON rows into memtriage models."""

from __future__ import annotations

import json
from pathlib import Path

from memtriage.models import Process


def load_rows(path: Path) -> list[dict]:
    """Load a plugin's JSON output, flattening tree output (``__children``) into one list."""
    if not path.exists():
        return []
    rows = json.loads(path.read_text(encoding="utf-8"))
    return list(flatten(rows))


def flatten(rows: list[dict]):
    for row in rows:
        children = row.get("__children") or []
        yield {k: v for k, v in row.items() if k != "__children"}
        yield from flatten(children)


def _int(value) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _process_from_row(row: dict, source: str) -> Process:
    return Process(
        pid=int(row["PID"]),
        ppid=_int(row.get("PPID")),
        name=str(row.get("ImageFileName") or ""),
        offset=_int(row.get("Offset(V)")),
        create_time=row.get("CreateTime"),
        exit_time=row.get("ExitTime"),
        threads=_int(row.get("Threads")),
        handles=_int(row.get("Handles")),
        session_id=_int(row.get("SessionId")),
        wow64=row.get("Wow64"),
        sources={source},
    )


def build_processes(raw_dir: Path) -> dict[int, Process]:
    """Merge pslist, psscan and cmdline output into one process table keyed by PID.

    pslist is authoritative for fields it reports; psscan adds processes that pslist
    missed (hidden or already exited) and records that it saw the others too.
    """
    processes: dict[int, Process] = {}
    for row in load_rows(raw_dir / "pslist.json"):
        proc = _process_from_row(row, "pslist")
        processes[proc.pid] = proc

    for row in load_rows(raw_dir / "psscan.json"):
        pid = int(row["PID"])
        if pid in processes:
            processes[pid].sources.add("psscan")
        else:
            processes[pid] = _process_from_row(row, "psscan")

    for row in load_rows(raw_dir / "cmdline.json"):
        pid = _int(row.get("PID"))
        if pid in processes and row.get("Args"):
            processes[pid].cmdline = str(row["Args"])

    return processes
