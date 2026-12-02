"""Finding Ghidra and running the Ghidra worker from the CLI or the app."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from memtriage.volrunner import _NO_WINDOW, _python

# Calls worth showing callers and decompiled code for, beyond the capability APIs
# configured in scoring.yaml.
EXTRA_NOTABLE_APIS = [
    "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "WinExec",
    "RegSetValueExA", "RegSetValueExW", "InternetOpenA", "InternetOpenW",
    "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpOpen", "connect", "send", "recv",
    "CryptReleaseContext", "DeleteFileA", "DeleteFileW", "MoveFileExA", "MoveFileExW",
    "FindFirstFileA", "FindFirstFileW", "OpenProcess", "TerminateProcess",
]


def notable_apis(config: dict) -> list[str]:
    groups = (((config.get("rules") or {}).get("file_capabilities") or {}).get("groups")
              or {})
    apis = [a for g in groups.values() for a in g.get("apis") or ()]
    return sorted(set(apis + EXTRA_NOTABLE_APIS))


def is_ghidra_dir(path: Path | str | None) -> bool:
    return bool(path) and (Path(path) / "support" / "launch.properties").is_file()


def find_ghidra(explicit: str | Path | None = None) -> Path | None:
    """An explicit folder, then GHIDRA_INSTALL_DIR, then the newest ghidra_* folder in
    the usual places. None if not found."""
    for candidate in (explicit, os.environ.get("GHIDRA_INSTALL_DIR")):
        if is_ghidra_dir(candidate):
            return Path(candidate)
    home = Path.home()
    roots = [home / "Tools", home, home / "Downloads", Path("C:/"), Path("C:/Tools"),
             Path(os.environ.get("ProgramFiles", "C:/Program Files")), Path("/opt")]
    found = []
    for root in roots:
        try:
            found += [p for p in root.glob("ghidra_*") if is_ghidra_dir(p)]
        except OSError:
            continue
    return max(found, key=lambda p: p.name) if found else None


def pyghidra_installed() -> bool:
    return getattr(sys, "frozen", False) or importlib.util.find_spec("pyghidra") is not None


def worker_command(job_file: Path) -> list[str]:
    if getattr(sys, "frozen", False):
        cli = Path(sys.executable).with_name("memtriage-cli.exe")
        return [str(cli if cli.exists() else sys.executable), "--ghidra-worker", str(job_file)]
    return [_python(), "-m", "memtriage.ghidra_worker", str(job_file)]


def image_is_64bit(case_root: Path) -> bool:
    try:
        rows = json.loads((Path(case_root) / "raw" / "info.json").read_text("utf-8"))
        info = {r.get("Variable"): r.get("Value") for r in rows}
        return str(info.get("Is64Bit", "True")).lower() == "true"
    except (OSError, ValueError):
        return True


@dataclass
class GhidraRun:
    ok: bool
    files: int = 0
    failed: list[str] = field(default_factory=list)
    error: str | None = None
    cancelled: bool = False
    seconds: float = 0.0


def run_ghidra(case_root: Path, snapshot, pids: list[int] | None, ghidra_dir: Path,
               apis: list[str], cancel: threading.Event | None = None,
               on_progress: Callable[[int, int, str], None] | None = None,
               timeout_s: float | None = None) -> GhidraRun:
    """Analyze the extracted files of ``pids`` (default: all) with Ghidra."""
    from memtriage.fileinfo import analysis_path

    is64 = image_is_64bit(case_root)
    files = []
    for fa in snapshot.files:
        if pids is not None and fa.pid not in pids:
            continue
        if not analysis_path(case_root, fa.file).exists():
            continue
        proc = snapshot.processes.get(fa.pid)
        if fa.is_pe or fa.kind == "executable":  # Ghidra's PE loader tolerates damage
            mode, base = "pe", 0
        else:
            wow64 = bool(proc and proc.wow64)
            mode = "raw64" if is64 and not wow64 else "raw32"
            region = next((r for r in snapshot.regions_for(fa.pid) if r.dump_file == fa.file),
                          None)
            base = region.start if region else 0
        files.append({"file": fa.file, "mode": mode, "base": base})
    if not files:
        return GhidraRun(ok=True)

    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="memtriage-job-") as tmp:
        job_file = Path(tmp) / "job.json"
        job_file.write_text(json.dumps({"ghidra_dir": str(ghidra_dir), "case": str(case_root),
                                        "apis": sorted(set(apis)), "files": files}), "utf-8")
        env = dict(os.environ, GHIDRA_INSTALL_DIR=str(ghidra_dir))
        try:
            proc = subprocess.Popen(worker_command(job_file), stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    text=True, encoding="utf-8", errors="replace", env=env,
                                    creationflags=_NO_WINDOW)
        except OSError as exc:
            return GhidraRun(ok=False, error=f"could not start the Ghidra worker: {exc}")

        lines: list[str] = []
        failed: list[str] = []

        def pump():
            for line in proc.stdout:
                line = line.rstrip()
                lines.append(line)
                parts = line.split(" ", 3)
                if parts[0] == "PROGRESS" and len(parts) == 4 and on_progress:
                    on_progress(int(parts[1]), int(parts[2]), parts[3])
                elif parts[0] == "DONE" and len(parts) >= 3 and parts[2] == "error":
                    failed.append(parts[1])

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        cancelled = False
        while proc.poll() is None:
            if cancel is not None and cancel.is_set():
                proc.kill()
                cancelled = True
                break
            if timeout_s is not None and time.monotonic() - start > timeout_s:
                proc.kill()
                break
            time.sleep(0.2)
        proc.wait()
        reader.join(timeout=5)

    seconds = round(time.monotonic() - start, 1)
    if cancelled:
        return GhidraRun(ok=False, cancelled=True, error="cancelled", seconds=seconds)
    if proc.returncode != 0 and not any(line.startswith("DONE") for line in lines):
        tail = "\n".join(lines[-15:])
        return GhidraRun(ok=False, error=f"Ghidra worker failed:\n{tail}", seconds=seconds)
    return GhidraRun(ok=True, files=len(files) - len(failed), failed=failed, seconds=seconds)
