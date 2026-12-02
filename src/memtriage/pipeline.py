"""The analyze → parse → score pipeline, shared by the CLI and the desktop app.

Callers get progress through plain callbacks and can stop a run with a
``threading.Event``, so the same code drives a terminal or a Qt worker thread.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from memtriage.case import Case
from memtriage.models import Snapshot
from memtriage.scoring import ScoreResult, load_config, score_snapshot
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
class AnalysisOutcome:
    results: list[PluginResult] = field(default_factory=list)
    cancelled: bool = False
    loaded: LoadedCase | None = None

    @property
    def failures(self) -> int:
        return sum(1 for r in self.results if not r.ok)


def load_case(root: Path, config: dict | None = None) -> LoadedCase:
    """Parse and score an existing case folder, writing snapshot.json and findings.json."""
    case = Case(Path(root))
    if not case.exists():
        raise FileNotFoundError(f"No memtriage case at {case.root} (missing manifest.json)")
    config = config or load_config()
    manifest = case.read_manifest()
    plugin_ok = {p["key"]: p["ok"] for p in manifest.get("plugins", [])}
    snap = build_snapshot(case.root, plugin_ok=plugin_ok)
    case.write_json("snapshot.json", snap.to_dict())
    scores = score_snapshot(snap, config)
    case.write_json("findings.json", scores.to_dict())
    return LoadedCase(case, manifest, snap, scores, config)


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
) -> AnalysisOutcome:
    """Run every plugin over ``image`` into ``case_root``, then parse and score.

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
    return outcome
