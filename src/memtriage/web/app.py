"""FastAPI app that serves one case folder read-only.

Everything shown comes from the case's JSON files; nothing re-runs Volatility. Strings in
a memory image (process names, command lines, paths) are attacker-controlled, so every
template is auto-escaped and nothing from the case is ever inserted as raw HTML.
"""

from __future__ import annotations

import json
import string
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from memtriage import __version__
from memtriage.models import Module

HERE = Path(__file__).parent
HEX_PREVIEW_BYTES = 512
_PRINTABLE = set(string.printable.encode()) - set(b"\t\n\r\x0b\x0c")


class CaseNotReady(Exception):
    pass


@dataclass
class CaseData:
    root: Path
    manifest: dict
    snapshot: dict
    findings: dict

    # --- lookups ---------------------------------------------------------------------
    def finding(self, pid: int) -> dict | None:
        return self._findings_by_pid.get(pid)

    def process(self, pid: int) -> dict | None:
        return self._procs.get(pid)

    def score(self, pid: int) -> int:
        f = self.finding(pid)
        return f["score"] if f else 0

    def by_pid(self, key: str, pid: int) -> list[dict]:
        return [row for row in self.snapshot.get(key, []) if row.get("pid") == pid]

    def children(self, pid: int) -> list[dict]:
        return sorted((p for p in self._procs.values()
                       if p.get("ppid") == pid and p["pid"] != pid), key=lambda p: p["pid"])

    def ancestors(self, pid: int) -> list[dict]:
        """Parent chain, nearest first. Stops on PID loops (PIDs get reused)."""
        chain, seen = [], {pid}
        proc = self._procs.get(pid)
        while proc and proc.get("ppid") in self._procs and proc["ppid"] not in seen:
            proc = self._procs[proc["ppid"]]
            seen.add(proc["pid"])
            chain.append(proc)
        return chain

    def tree_roots(self) -> list[dict]:
        return sorted((p for p in self._procs.values()
                       if p.get("ppid") not in self._procs or p.get("ppid") == p["pid"]),
                      key=lambda p: p["pid"])

    def __post_init__(self):
        self._procs = {p["pid"]: p for p in self.snapshot.get("processes", [])}
        self._findings_by_pid = {f["process"]["pid"]: f
                                 for f in self.findings.get("findings", [])}


class CaseLoader:
    """Loads a case's JSON files, reloading only when they change on disk (so re-running
    ``memtriage score`` shows up on the next page refresh)."""

    FILES = ("manifest.json", "snapshot.json", "findings.json")

    def __init__(self, root: Path):
        self.root = Path(root)
        self._stamp = None
        self._data: CaseData | None = None

    def get(self) -> CaseData:
        paths = [self.root / name for name in self.FILES]
        missing = [p.name for p in paths if not p.exists()]
        if missing:
            raise CaseNotReady(", ".join(missing))
        stamp = tuple(p.stat().st_mtime_ns for p in paths)
        if stamp != self._stamp or self._data is None:
            loaded = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
            self._data = CaseData(self.root, *loaded)
            self._stamp = stamp
        return self._data


def hex_rows(data: bytes, base: int = 0, width: int = 16) -> list[dict]:
    rows = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        rows.append({
            "offset": base + off,
            "hex": " ".join(f"{b:02x}" for b in chunk),
            "ascii": "".join(chr(b) if b in _PRINTABLE else "." for b in chunk),
        })
    return rows


def read_dump(case_root: Path, rel: str | None, limit: int = HEX_PREVIEW_BYTES) -> bytes | None:
    """Read the start of a dumped region. Refuses any path outside ``case/dumps``."""
    if not rel:
        return None
    dumps = (case_root / "dumps").resolve()
    path = (case_root / rel).resolve()
    if dumps not in path.parents or not path.is_file():
        return None
    with path.open("rb") as fh:
        return fh.read(limit)


def create_app(case_root: Path) -> FastAPI:
    loader = CaseLoader(case_root)
    app = FastAPI(title="memtriage", version=__version__, docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["hex"] = lambda n: f"{n:#x}" if isinstance(n, int) else "—"
    templates.env.globals["version"] = __version__

    def render(request: Request, name: str, **ctx) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx)

    @app.exception_handler(CaseNotReady)
    async def not_ready(request: Request, exc: CaseNotReady):
        return render(request, "not_ready.html", missing=str(exc), root=str(loader.root))

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request):
        case = loader.get()
        return render(request, "overview.html", case=case,
                      findings=case.findings.get("findings", []))

    @app.get("/tree", response_class=HTMLResponse)
    def tree(request: Request):
        return render(request, "tree.html", case=loader.get())

    @app.get("/process/{pid}", response_class=HTMLResponse)
    def process(request: Request, pid: int):
        case = loader.get()
        proc = case.process(pid)
        if proc is None:
            raise HTTPException(404, f"No process with PID {pid} in this case")
        regions = []
        for r in case.by_pid("regions", pid):
            data = read_dump(case.root, r.get("dump_file"))
            if data is None and r.get("hexdump"):
                try:
                    data = bytes.fromhex(r["hexdump"].replace(" ", ""))
                except ValueError:
                    data = None
            regions.append({**r, "rows": hex_rows(data, r["start"]) if data else [],
                            "from_dump": r.get("dump_file") is not None})
        modules = case.by_pid("modules", pid)
        return render(
            request, "process.html", case=case, proc=proc,
            finding=case.finding(pid) or {"score": 0, "severity": "none", "signals": []},
            ancestors=case.ancestors(pid), children=case.children(pid),
            regions=regions,
            unlinked=[m for m in modules if Module(**m).unlinked], module_count=len(modules),
            connections=case.by_pid("connections", pid),
            hollowing=case.by_pid("hollowing", pid),
        )

    # --- JSON API ----------------------------------------------------------------------
    @app.get("/api/findings")
    def api_findings():
        return JSONResponse(loader.get().findings)

    @app.get("/api/snapshot")
    def api_snapshot():
        return JSONResponse(loader.get().snapshot)

    @app.get("/api/manifest")
    def api_manifest():
        return JSONResponse(loader.get().manifest)

    @app.get("/api/process/{pid}")
    def api_process(pid: int):
        case = loader.get()
        proc = case.process(pid)
        if proc is None:
            raise HTTPException(404, f"No process with PID {pid} in this case")
        return {
            "process": proc,
            "finding": case.finding(pid),
            "regions": case.by_pid("regions", pid),
            "modules": case.by_pid("modules", pid),
            "connections": case.by_pid("connections", pid),
            "hollowing": case.by_pid("hollowing", pid),
            "children": [c["pid"] for c in case.children(pid)],
        }

    return app

