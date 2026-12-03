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
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

# Keep Windows from flashing a console window for every plugin when run from the app.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass(frozen=True)
class PluginSpec:
    """One Volatility plugin run. ``key`` names the output file (``raw/<key>.json``)."""

    name: str
    key: str
    args: tuple[str, ...] = ()
    dumps: bool = False  # writes files into the dump directory
    memtriage_plugin: bool = False  # a plugin shipped with memtriage (in PLUGIN_DIR)


# Volatility plugins memtriage ships itself, loaded with ``vol -p``.
PLUGIN_DIR = Path(__file__).resolve().parent / "volplugins"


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
    # Handles: named mutexes (malware "already running" markers) and which processes
    # hold handles to which (e.g. something reading lsass memory).
    PluginSpec("windows.handles", "handles"),
    PluginSpec("windows.svcscan", "svcscan"),
    # Commands typed into consoles. memtriage's own plugin: Volatility's windows.cmdscan
    # only knows Windows 10 and 11, this one adds Windows 7.
    PluginSpec("memtriage_cmdhistory.CmdHistory", "cmdhistory", memtriage_plugin=True),
    # Volatility's windows.registry.scheduled_tasks, made to accept 32-bit images.
    PluginSpec("memtriage_schtasks.ScheduledTasks", "schtasks", memtriage_plugin=True),
    # Autostart (Run / RunOnce) keys, searched in every loaded hive.
    PluginSpec("windows.registry.printkey", "runkeys_machine",
               args=("--key", "Microsoft\\Windows\\CurrentVersion\\Run")),
    PluginSpec("windows.registry.printkey", "runkeys_machine_once",
               args=("--key", "Microsoft\\Windows\\CurrentVersion\\RunOnce")),
    PluginSpec("windows.registry.printkey", "runkeys_wow64",
               args=("--key", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run")),
    PluginSpec("windows.registry.printkey", "runkeys_user",
               args=("--key", "Software\\Microsoft\\Windows\\CurrentVersion\\Run")),
    PluginSpec("windows.registry.printkey", "runkeys_user_once",
               args=("--key", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce")),
)
RUNKEY_PLUGINS = ("runkeys_machine", "runkeys_machine_once", "runkeys_wow64", "runkeys_user",
                  "runkeys_user_once")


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


def _python() -> str:
    """The console Python. The desktop app runs under pythonw.exe; prefer the python.exe
    beside it so child processes behave normally."""
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe" and (exe.parent / "python.exe").exists():
        return str(exe.parent / "python.exe")
    return sys.executable


def resolve_vol_command(vol: str | None = None) -> list[str]:
    """Work out how to launch Volatility 3.

    ``vol`` may be a path to an executable or to a ``.py`` script (run with the current
    Python). With no override, use the ``vol`` installed next to this Python (a desktop
    shortcut may not have the venv on PATH), then ``vol`` on PATH, then the installed
    ``volatility3`` package.
    """
    if vol:
        if vol.lower().endswith(".py"):
            return [_python(), vol]
        return [vol]
    if getattr(sys, "frozen", False):
        # Windows build: Volatility is bundled, run by the console executable (a windowed
        # one has no stdout to send JSON through). See packaging/entry.py.
        cli = Path(sys.executable).with_name("memtriage-cli.exe")
        return [str(cli if cli.exists() else sys.executable), "--volatility"]
    here = Path(sys.executable).parent
    for name in ("vol.exe", "vol"):
        if (here / name).is_file():
            return [str(here / name)]
    found = shutil.which("vol")
    if found:
        return [found]
    return [_python(), "-c", "import sys; from volatility3.cli import main; sys.exit(main())"]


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
    cancel: threading.Event | None = None,
) -> PluginResult:
    """Run one plugin, write its JSON to ``raw_dir/<key>.json`` and stderr to ``log_dir``.

    Setting ``cancel`` kills the Volatility process within a fraction of a second."""
    command = [*vol_cmd, "-q", "-r", "json", "-f", str(image)]
    if spec.memtriage_plugin:
        command += ["-p", str(PLUGIN_DIR)]
    if spec.dumps:
        dump_dir.mkdir(parents=True, exist_ok=True)
        command += ["-o", str(dump_dir)]
    command += [spec.name, *spec.args]

    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace", creationflags=_NO_WINDOW,
        )
    except OSError as exc:
        return PluginResult(spec.name, spec.key, False, None, time.monotonic() - start,
                            error=f"could not start Volatility: {exc}", command=command)

    while True:
        try:
            stdout, stderr = proc.communicate(timeout=0.2)
            break
        except subprocess.TimeoutExpired:
            stop = None
            if cancel is not None and cancel.is_set():
                stop = "cancelled"
            elif timeout_s is not None and time.monotonic() - start > timeout_s:
                stop = f"timed out after {timeout_s}s"
            if stop:
                proc.kill()
                proc.communicate()
                return PluginResult(spec.name, spec.key, False, None,
                                    time.monotonic() - start, error=stop, command=command)
    duration = time.monotonic() - start

    if stderr.strip():
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / f"{spec.key}.stderr.txt").write_text(stderr, encoding="utf-8")

    if proc.returncode != 0:
        return PluginResult(spec.name, spec.key, False, proc.returncode, duration,
                            error=_last_line(stderr) or f"exit code {proc.returncode}",
                            command=command)
    try:
        rows = json.loads(stdout)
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
