"""Run Volatility 3 plugins as subprocesses and capture their JSON output.

Volatility is run out-of-process (``vol -r json``) rather than through its Python API:
the CLI output format is stable across releases, a crashing plugin cannot take memtriage
down with it, and tests can swap in a fake ``vol`` that replays recorded output.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class PluginSpec:
    """One Volatility plugin run. ``key`` names the output file (``raw/<key>.json``)."""

    name: str
    key: str
    args: tuple[str, ...] = ()
    dumps: bool = False  # writes files into the dump directory


DEFAULT_PLUGINS: tuple[PluginSpec, ...] = (
    PluginSpec("windows.info", "info"),
    PluginSpec("windows.pslist", "pslist"),
    PluginSpec("windows.psscan", "psscan"),
    PluginSpec("windows.pstree", "pstree"),
    PluginSpec("windows.cmdline", "cmdline"),
    PluginSpec("windows.netscan", "netscan"),
    # Detection plugins live under windows.malware.* in current Volatility 3; the old
    # top-level names (windows.malfind, ...) are deprecated aliases due for removal.
    PluginSpec("windows.malware.ldrmodules", "ldrmodules"),
    PluginSpec("windows.malware.malfind", "malfind", args=("--dump",), dumps=True),
    PluginSpec("windows.malware.hollowprocesses", "hollowprocesses"),
    PluginSpec("windows.malware.pebmasquerade", "pebmasquerade"),
    PluginSpec("windows.malware.processghosting", "processghosting"),
)


@dataclass
class PluginResult:
    name: str
    key: str
    ok: bool
    returncode: int | None
    duration_s: float
    rows: int = 0
    output: str | None = None  # path relative to the case root
    error: str | None = None
    command: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def resolve_vol_command(vol: str | None = None) -> list[str]:
    """Work out how to launch Volatility 3.

    ``vol`` may be a path to an executable or to a ``.py`` script (run with the current
    Python). With no override, use ``vol`` on PATH, then fall back to the installed
    ``volatility3`` package.
    """
    if vol:
        if vol.lower().endswith(".py"):
            return [sys.executable, vol]
        return [vol]
    found = shutil.which("vol")
    if found:
        return [found]
    return [sys.executable, "-c", "import sys; from volatility3.cli import main; sys.exit(main())"]


def count_rows(rows: list) -> int:
    """Count rows including nested ``__children`` (tree plugins such as pstree)."""
    total = 0
    for row in rows:
        total += 1
        if isinstance(row, dict):
            total += count_rows(row.get("__children") or [])
    return total


def run_plugin(
    spec: PluginSpec,
    image: Path,
    raw_dir: Path,
    dump_dir: Path,
    log_dir: Path,
    vol_cmd: list[str],
    timeout_s: float | None = None,
    case_root: Path | None = None,
) -> PluginResult:
    """Run one plugin, write its JSON to ``raw_dir/<key>.json`` and stderr to ``log_dir``."""
    command = [*vol_cmd, "-q", "-r", "json", "-f", str(image)]
    if spec.dumps:
        dump_dir.mkdir(parents=True, exist_ok=True)
        command += ["-o", str(dump_dir)]
    command += [spec.name, *spec.args]

    start = time.monotonic()
    try:
        proc = subprocess.run(
            command, check=False, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return PluginResult(spec.name, spec.key, False, None, time.monotonic() - start,
                            error=f"timed out after {timeout_s}s", command=command)
    except OSError as exc:
        return PluginResult(spec.name, spec.key, False, None, time.monotonic() - start,
                            error=f"could not start Volatility: {exc}", command=command)
    duration = time.monotonic() - start

    if proc.stderr.strip():
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / f"{spec.key}.stderr.txt").write_text(proc.stderr, encoding="utf-8")

    if proc.returncode != 0:
        return PluginResult(spec.name, spec.key, False, proc.returncode, duration,
                            error=_last_line(proc.stderr) or f"exit code {proc.returncode}",
                            command=command)
    try:
        rows = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return PluginResult(spec.name, spec.key, False, proc.returncode, duration,
                            error=f"output was not JSON: {exc}", command=command)
    if not isinstance(rows, list):
        return PluginResult(spec.name, spec.key, False, proc.returncode, duration,
                            error="output JSON was not a list of rows", command=command)

    raw_dir.mkdir(parents=True, exist_ok=True)
    out_path = raw_dir / f"{spec.key}.json"
    out_path.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    rel = out_path.relative_to(case_root) if case_root else out_path
    return PluginResult(spec.name, spec.key, True, proc.returncode, duration,
                        rows=count_rows(rows), output=rel.as_posix(), command=command)


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""
