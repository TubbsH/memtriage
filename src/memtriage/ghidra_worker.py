"""Optional Ghidra stage: run in its own process (``python -m memtriage.ghidra_worker``).

Ghidra runs inside a JVM that can only start once per process, takes a while to start,
and can crash on malformed input, so the app and CLI launch this worker and read its
progress from stdout. For each extracted file it records, in the file's
``case/analysis/<name>.json`` under ``"ghidra"``:

- the number of functions Ghidra found,
- which functions call each notable API (the capability APIs from scoring.yaml), and
- the decompiled C of the functions making those calls (the code an analyst reads first).

Files are loaded straight from bytes: quarantined files are decoded in memory, and the
temporary Ghidra project is deleted afterwards, so no raw copy is left on disk.

Usage: python -m memtriage.ghidra_worker JOB.json
JOB.json: {"ghidra_dir": ..., "case": ..., "apis": [...],
           "files": [{"file": "dumps/...", "mode": "pe"|"raw32"|"raw64", "base": int}]}
Prints "PROGRESS <i> <n> <file>" before each file and "DONE <file> ok|error ..." after.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

MAX_DECOMPILED = 6
MAX_C_LINES = 250
DECOMPILE_TIMEOUT_S = 30
ANALYSIS_TIMEOUT_S = 600


def _say(*parts) -> None:
    print(*parts, flush=True)


def _api_callers(prog, wanted: set[str], monitor) -> dict[str, list[dict]]:
    """For each wanted API (lower-case), the functions that call it.

    Calls go through the import table (``call dword ptr [IAT slot]``), which Ghidra
    records as COMPUTED_CALL references to the external symbol, plus a DATA reference
    from the slot itself. getCalledFunctions() misses those indirect calls, so walk each
    imported symbol's references instead, following slot references one hop."""
    fm, rm = prog.getFunctionManager(), prog.getReferenceManager()
    callers: dict[str, list[dict]] = {}

    def add(api: str, func) -> None:
        if func.isThunk() or func.isExternal():  # the import stub is not a caller
            return
        entry = {"function": str(func.getName()), "address": str(func.getEntryPoint())}
        bucket = callers.setdefault(api, [])
        if entry not in bucket:
            bucket.append(entry)

    for sym in prog.getSymbolTable().getExternalSymbols():
        api = str(sym.getName()).lower()
        if api not in wanted:
            continue
        for ref in sym.getReferences():
            if monitor.isCancelled():
                return callers
            func = fm.getFunctionContaining(ref.getFromAddress())
            if func is not None:
                add(api, func)
                continue
            for hop in rm.getReferencesTo(ref.getFromAddress()):  # code -> IAT slot
                func = fm.getFunctionContaining(hop.getFromAddress())
                if func is not None:
                    add(api, func)
    return callers


def _decompile(prog, addresses: list[str], monitor) -> list[dict]:
    from ghidra.app.decompiler import DecompInterface
    ifc = DecompInterface()
    ifc.openProgram(prog)
    out = []
    try:
        fm, af = prog.getFunctionManager(), prog.getAddressFactory()
        for addr in addresses[:MAX_DECOMPILED]:
            func = fm.getFunctionAt(af.getAddress(addr))
            if func is None:
                continue
            res = ifc.decompileFunction(func, DECOMPILE_TIMEOUT_S, monitor)
            if res is None or not res.decompileCompleted():
                continue
            c = str(res.getDecompiledFunction().getC()).strip().splitlines()
            more = len(c) - MAX_C_LINES
            text = "\n".join(c[:MAX_C_LINES]) + (f"\n/* ... {more} more lines */" if more > 0
                                                 else "")
            out.append({"function": str(func.getName()), "address": addr, "c": text})
    finally:
        ifc.dispose()
    return out


def analyze_file(project, data: bytes, job: dict, wanted: set[str]) -> dict:
    import jpype
    import pyghidra
    from ghidra.app.util.bin import ByteArrayProvider
    from ghidra.program.flatapi import FlatProgramAPI

    name = Path(job["file"]).name
    provider = ByteArrayProvider(name, jpype.JArray(jpype.JByte)(data))
    loader = (pyghidra.program_loader().source(provider).project(project)
              .projectFolderPath("/").name(name))
    if job["mode"] == "pe":
        loader = loader.addLoaderArg("-loader-linkExistingProjectLibraries", "false")
    else:
        from ghidra.app.util.opinion import BinaryLoader
        lang = "x86:LE:64:default" if job["mode"] == "raw64" else "x86:LE:32:default"
        loader = (loader.loaders(BinaryLoader.class_).language(lang).compiler("windows")
                  .addLoaderArg("-loader-baseAddr", hex(int(job.get("base") or 0))))
    started = time.monotonic()
    results = loader.load()
    try:
        prog = results.getPrimaryDomainObject()
        monitor = pyghidra.task_monitor(ANALYSIS_TIMEOUT_S)
        if job["mode"] != "pe":  # raw code has no entry point: start at the region
            start = prog.getMemory().getBlocks()[0].getStart()
            with pyghidra.transaction(prog, "region entry"):
                api = FlatProgramAPI(prog)
                api.disassemble(start)
                api.createFunction(start, "region_entry")
        pyghidra.analyze(prog, monitor)
        # The analysis monitor reports itself cancelled once analyze() returns, which
        # would silently stop everything after it: use a fresh one.
        monitor = pyghidra.task_monitor(ANALYSIS_TIMEOUT_S)
        callers = _api_callers(prog, wanted, monitor)
        # Decompile the functions that make the most notable calls first.
        ranked: dict[str, int] = {}
        for entries in callers.values():
            for e in entries:
                ranked[e["address"]] = ranked.get(e["address"], 0) + 1
        order = sorted(ranked, key=lambda a: -ranked[a])
        if job["mode"] != "pe" and not order:
            order = [str(prog.getMemory().getBlocks()[0].getStart())]
        return {
            "ok": True,
            "format": str(prog.getExecutableFormat()),
            "language": str(prog.getLanguageID()),
            "functions": int(prog.getFunctionManager().getFunctionCount()),
            "api_callers": callers,
            "decompiled": _decompile(prog, order, monitor),
            "seconds": round(time.monotonic() - started, 1),
            "ghidra_version": _ghidra_version(),
        }
    finally:
        results.close()


def _ghidra_version() -> str:
    from ghidra.framework import Application
    return str(Application.getApplicationVersion())


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    job = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    os.environ["GHIDRA_INSTALL_DIR"] = job["ghidra_dir"]
    case = Path(job["case"])
    wanted = {a.lower() for a in job.get("apis", [])}

    import pyghidra

    from memtriage.fileinfo import analysis_path, read_extracted
    pyghidra.start()

    tmp = tempfile.mkdtemp(prefix="memtriage-ghidra-")
    project = pyghidra.open_project(tmp, "memtriage", create=True)
    failures = 0
    try:
        files = job["files"]
        for i, fjob in enumerate(files):
            _say("PROGRESS", i, len(files), fjob["file"])
            data = read_extracted(case, fjob["file"])
            if data is None:
                result = {"ok": False, "error": "file not found"}
            else:
                try:
                    result = analyze_file(project, data, fjob, wanted)
                except Exception as exc:  # noqa: BLE001 (one bad file must not stop the rest)
                    result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:500]}
            path = analysis_path(case, fjob["file"])
            if path.exists():
                record = json.loads(path.read_text(encoding="utf-8"))
                record["ghidra"] = result
                path.write_text(json.dumps(record), encoding="utf-8")
            failures += 0 if result.get("ok") else 1
            _say("DONE", fjob["file"], "ok" if result.get("ok") else "error",
                 result.get("error", ""))
    finally:
        project.close()
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if failures and failures == len(job["files"]) else 0


if __name__ == "__main__":
    sys.exit(main())
