"""The analyze → parse → score pipeline, shared by the CLI and the desktop app.

Callers get progress through plain callbacks and can stop a run with a
``threading.Event``, so the same code drives a terminal or a Qt worker thread.
"""

from __future__ import annotations

import json
import tempfile
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from memtriage.case import Case
from memtriage.models import Snapshot
from memtriage.scoring import ScoreResult, load_config, score_snapshot, severity
from memtriage.volparse import build_snapshot
from memtriage.volrunner import (
    DEFAULT_PLUGINS,
    PluginResult,
    PluginSpec,
    resolve_vol_command,
    run_plugin,
)


class CaseExistsError(Exception):
    pass


SEVERITY_LEVELS = ["low", "medium", "high", "critical"]
EXTRACT_SPEC_NAME = "windows.pslist"


def pids_at_least(loaded: LoadedCase, level: str) -> list[int]:
    """Processes whose severity is ``level`` or worse, highest score first."""
    keep = set(SEVERITY_LEVELS[SEVERITY_LEVELS.index(level):])
    return [f.process.pid for f in loaded.scores.findings
            if severity(f.score, loaded.config) in keep]


def extract_executables(case_root: Path, pids: Sequence[int], vol: str | None = None,
                        image: Path | None = None, timeout_s: float | None = None,
                        cancel: threading.Event | None = None) -> PluginResult:
    """Extract the executables of ``pids`` from the image into ``case/dumps/``.

    Runs ``windows.pslist --pid ... --dump`` once and merges its rows into
    ``raw/executables.json`` (earlier extractions are kept), so the files are tracked
    like malfind's regions and can be quarantined. Writes working malware to disk:
    callers offer quarantine afterwards."""
    case = Case(Path(case_root))
    manifest = case.read_manifest()
    image = Path(image or manifest["image"]["path"])
    if vol is None:
        vol = manifest.get("vol")
    spec = PluginSpec(EXTRACT_SPEC_NAME, "executables",
                      args=("--pid", *[str(p) for p in pids], "--dump"), dumps=True)
    with tempfile.TemporaryDirectory() as tmp:
        result = run_plugin(spec, image, Path(tmp), case.dump_dir, case.log_dir,
                            resolve_vol_command(vol), timeout_s=timeout_s, cancel=cancel)
        if result.ok:
            new_rows = json.loads((Path(tmp) / "executables.json").read_text("utf-8"))
            target = case.raw_dir / "executables.json"
            old_rows = json.loads(target.read_text("utf-8")) if target.exists() else []
            fresh = {row.get("PID") for row in new_rows}
            merged = [r for r in old_rows if r.get("PID") not in fresh] + new_rows
            target.write_text(json.dumps(merged, indent=1), encoding="utf-8")
            result.output = "raw/executables.json"
    manifest = case.read_manifest()
    manifest.setdefault("extractions", []).append({**result.to_dict(), "pids": list(pids)})
    case.write_manifest(manifest)
    return result


@dataclass
class LoadedCase:
    """A case folder read back into memory: what the app displays."""

    case: Case
    manifest: dict
    snapshot: Snapshot
    scores: ScoreResult
    config: dict

    @property
    def root(self) -> Path:
        return self.case.root

    @property
    def plugin_results(self) -> list[dict]:
        return self.manifest.get("plugins", [])


@dataclass
class FileAnalysisResult:
    files: int = 0
    ghidra: object | None = None  # memtriage.ghidra.GhidraRun when Ghidra ran
    yara: object | None = None    # memtriage.yarascan.RuleSet that was used


@dataclass
class AnalysisOutcome:
    results: list[PluginResult] = field(default_factory=list)
    cancelled: bool = False
    loaded: LoadedCase | None = None
    extraction: PluginResult | None = None
    file_analysis: FileAnalysisResult | None = None

    @property
    def failures(self) -> int:
        return sum(1 for r in self.results if not r.ok)


def load_case(root: Path, config: dict | None = None, use_baseline: bool = True,
              write: bool = True) -> LoadedCase:
    """Parse and score an existing case folder, writing snapshot.json and findings.json
    (unless ``write`` is False). ``use_baseline=False`` ignores the case's baseline, as
    when the case is itself read to build a baseline."""
    case = Case(Path(root))
    if not case.exists():
        raise FileNotFoundError(f"No memtriage case at {case.root} (missing manifest.json)")
    config = config or load_config()
    manifest = case.read_manifest()
    plugin_ok = {p["key"]: p["ok"] for p in manifest.get("plugins", [])}
    if manifest.get("file_analysis"):
        plugin_ok["fileanalysis"] = bool(manifest["file_analysis"].get("ok"))
        yara_entry = manifest["file_analysis"].get("yara")
        if yara_entry is not None:
            plugin_ok["yara"] = bool(yara_entry.get("ok"))
    if manifest.get("lookups"):
        plugin_ok["lookups"] = bool(manifest["lookups"].get("ok"))
    snap = build_snapshot(case.root, plugin_ok=plugin_ok)
    if manifest.get("baseline") and use_baseline:
        _attach_baseline(snap, case.root, manifest["baseline"], config)
    if manifest.get("iocs") and use_baseline:
        _attach_iocs(snap, manifest["iocs"], LoadedCase(case, manifest, snap, None, config))
    scores = score_snapshot(snap, config)
    if write:
        case.write_json("snapshot.json", snap.to_dict())
        case.write_json("findings.json", scores.to_dict())
    return LoadedCase(case, manifest, snap, scores, config)


def _attach_baseline(snap, root: Path, entry: dict, config: dict) -> None:
    """Compare the snapshot with the baseline the case was set to compare against."""
    from memtriage import baseline
    try:
        base = baseline.load(entry["path"], config)
    except (OSError, ValueError, KeyError) as exc:
        snap.plugin_ok["baseline"] = False  # rules report "not checked"
        entry["error"] = str(exc)
        return
    snap.baseline = base
    snap.baseline_diff = baseline.diff(snap, base, root)
    snap.plugin_ok["baseline"] = True


def _attach_iocs(snap, entry: dict, loaded: LoadedCase) -> None:
    """Check the snapshot against the indicator lists the case was set to use."""
    from memtriage import iocs
    try:
        ind = iocs.load(entry.get("paths") or [])
    except (OSError, ValueError) as exc:
        snap.plugin_ok["iocs"] = False  # the rule reports "not checked"
        entry["error"] = str(exc)
        return
    snap.iocs = ind
    snap.ioc_hits = iocs.match_case(loaded, ind)
    snap.plugin_ok["iocs"] = True


def set_iocs(case_root: Path, paths=None) -> None:
    """Check a case against indicator lists (STIX bundles or text files) from now on, or
    stop (``None`` or empty). Call load_case afterwards to re-score."""
    case = Case(Path(case_root))
    manifest = case.read_manifest()
    if not paths:
        manifest.pop("iocs", None)
    else:
        from memtriage import iocs
        ind = iocs.load(paths)  # fail now, not on every load
        manifest["iocs"] = {"paths": [str(Path(p).resolve()) for p in paths],
                            "summary": ind.summary()}
    case.write_manifest(manifest)


def set_baseline(case_root: Path, source: str | Path | None) -> None:
    """Compare a case with ``source`` (a baseline .json or a clean case folder) from now
    on, or stop comparing (``None``). Call load_case afterwards to re-score."""
    case = Case(Path(case_root))
    manifest = case.read_manifest()
    if source is None:
        manifest.pop("baseline", None)
    else:
        from memtriage import baseline
        base = baseline.load(source)  # fail now, not on every load
        manifest["baseline"] = {"path": str(Path(source).resolve()),
                                "summary": base.summary()}
    case.write_manifest(manifest)


def analyze_files(case_root: Path, pids: Sequence[int] | None = None,
                  ghidra_dir: Path | None = None, config: dict | None = None,
                  yara_dirs: Sequence[str | Path] | None = None,
                  cancel: threading.Event | None = None,
                  on_ghidra_progress: Callable[[int, int, str], None] | None = None
                  ) -> FileAnalysisResult:
    """Analyze extracted files (imports, strings) and, with ``ghidra_dir``, run Ghidra on
    them. Records the run in the manifest so the file rules know they were checked."""
    from memtriage.fileinfo import analyze_case_files

    case = Case(Path(case_root))
    config = config or load_config()
    from memtriage.yarascan import load_rules

    snapshot = build_snapshot(case.root, plugin_ok={})
    ruleset = load_rules(list(yara_dirs or []))
    done = analyze_case_files(case.root, snapshot, pids, ruleset=ruleset)
    result = FileAnalysisResult(files=len(done), yara=ruleset)
    entry = {"ok": True, "files": len(done), "pids": list(pids) if pids is not None else None,
             "yara": {"ok": ruleset.rules is not None, "rules": ruleset.count,
                      "rule_files": ruleset.files, "errors": ruleset.errors,
                      "fingerprint": ruleset.fingerprint,
                      "dirs": [str(d) for d in (yara_dirs or [])]}}
    if ghidra_dir is not None and done and not (cancel is not None and cancel.is_set()):
        from memtriage.ghidra import notable_apis, run_ghidra
        snapshot = build_snapshot(case.root, plugin_ok={})  # now with the analyses
        run = run_ghidra(case.root, snapshot, list(pids) if pids is not None else None,
                         Path(ghidra_dir), notable_apis(config), cancel=cancel,
                         on_progress=on_ghidra_progress)
        result.ghidra = run
        entry["ghidra"] = {"ok": run.ok, "files": run.files, "failed": run.failed,
                           "error": run.error, "seconds": run.seconds,
                           "ghidra_dir": str(ghidra_dir)}
    manifest = case.read_manifest()
    manifest["file_analysis"] = entry
    manifest.setdefault("file_analysis_history", []).append(entry)
    case.write_manifest(manifest)
    return result


def lookup_files(case_root: Path, keys: dict[str, str], pids: Sequence[int] | None = None,
                 cancel: threading.Event | None = None,
                 on_progress: Callable[[int, int, str], None] | None = None,
                 transport=None, vt_delay: float | None = None):
    """Look up the fingerprints of extracted files (opt-in; needs API keys) and record the
    run in the manifest. Returns a memtriage.lookup.LookupRun."""
    from memtriage import lookup

    if not keys:
        raise ValueError("no API keys: set VT_API_KEY and/or MALWAREBAZAAR_API_KEY")
    case = Case(Path(case_root))
    snapshot = build_snapshot(case.root, plugin_ok={})
    kwargs = {}
    if transport is not None:
        kwargs["transport"] = transport
    if vt_delay is not None:
        kwargs["vt_delay"] = vt_delay
    run = lookup.lookup_case(case.root, snapshot, keys,
                             set(pids) if pids is not None else None,
                             cancel=cancel, on_progress=on_progress, **kwargs)
    entry = {"ok": run.queried > 0 and not run.cancelled, "providers": sorted(keys),
             "files": run.files, "queried": run.queried, "stopped": run.stopped,
             "errors": run.errors[:20], "cancelled": run.cancelled,
             "pids": list(pids) if pids is not None else None}
    manifest = case.read_manifest()
    previous = manifest.get("lookups") or {}
    if previous.get("ok") and not entry["ok"]:
        entry["ok"] = True  # earlier lookups still stand
    manifest["lookups"] = entry
    manifest.setdefault("lookups_history", []).append(entry)
    case.write_manifest(manifest)
    return run


def run_analysis(
    image: Path,
    case_root: Path,
    plugins: Sequence[PluginSpec] = DEFAULT_PLUGINS,
    vol: str | None = None,
    config: dict | None = None,
    timeout_s: float | None = None,
    overwrite: bool = False,
    cancel: threading.Event | None = None,
    on_plugin_start: Callable[[int, int, PluginSpec], None] | None = None,
    on_plugin_done: Callable[[int, int, PluginResult], None] | None = None,
    extract_level: str | None = "high",
    on_extract: Callable[[list[int], PluginResult | None], None] | None = None,
    on_extract_start: Callable[[list[int]], None] | None = None,
    ghidra_dir: Path | None = None,
    on_ghidra_progress: Callable[[int, int, str], None] | None = None,
    yara_dirs: Sequence[str | Path] | None = None,
) -> AnalysisOutcome:
    """Run every plugin over ``image`` into ``case_root``, then parse and score.

    Then, unless ``extract_level`` is None, extract the executables of processes at that
    severity or worse (``on_extract`` is called with the PIDs and the result, or with
    None when there was nothing to extract).
    A cancelled run keeps what finished so far in the manifest but is not scored.
    """
    image = Path(image)
    if not image.is_file():
        raise FileNotFoundError(f"Memory image not found: {image}")
    case = Case(Path(case_root))
    if case.exists() and not overwrite:
        raise CaseExistsError(f"{case.root} already holds a memtriage case")
    config = config or load_config()  # fail on a bad config before the slow part

    vol_cmd = resolve_vol_command(vol)
    manifest = case.create(image)
    manifest["vol"] = vol  # so the app can extract more later with the same Volatility
    case.write_manifest(manifest)
    outcome = AnalysisOutcome()
    total = len(plugins)
    for i, spec in enumerate(plugins):
        if cancel is not None and cancel.is_set():
            outcome.cancelled = True
            break
        if on_plugin_start:
            on_plugin_start(i, total, spec)
        result = run_plugin(spec, image, case.raw_dir, case.dump_dir, case.log_dir, vol_cmd,
                            timeout_s=timeout_s, case_root=case.root, cancel=cancel)
        outcome.results.append(result)
        manifest["plugins"].append(result.to_dict())
        case.write_manifest(manifest)
        if on_plugin_done:
            on_plugin_done(i, total, result)
        if result.error == "cancelled":
            outcome.cancelled = True
            break

    if not outcome.cancelled:
        outcome.loaded = load_case(case.root, config)
        if extract_level and not (cancel is not None and cancel.is_set()):
            pids = pids_at_least(outcome.loaded, extract_level)
            result = None
            if pids:
                if on_extract_start:
                    on_extract_start(pids)
                result = extract_executables(case.root, pids, vol=vol, image=image,
                                             timeout_s=timeout_s, cancel=cancel)
                outcome.extraction = result
                outcome.loaded = load_case(case.root, config)
            if on_extract:
                on_extract(pids, result)
        if not (cancel is not None and cancel.is_set()):
            # Static facts for every extracted file (fast); Ghidra only when asked.
            outcome.file_analysis = analyze_files(
                case.root, None, ghidra_dir=ghidra_dir, config=config, cancel=cancel,
                on_ghidra_progress=on_ghidra_progress, yara_dirs=yara_dirs)
            outcome.loaded = load_case(case.root, config)
    return outcome
