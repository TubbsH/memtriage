"""Command-line interface: ``memtriage analyze`` / ``score`` / ``gui`` / ..."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from memtriage import __version__
from memtriage.pipeline import CaseExistsError, LoadedCase, load_case, run_analysis
from memtriage.quarantine import (
    QuarantineError,
    list_quarantine,
    quarantine_process,
    restore_process,
)
from memtriage.scoring import default_config_text, load_config, severity
from memtriage.volrunner import DEFAULT_PLUGINS


def _select_plugins(selection: str | None):
    if not selection:
        return list(DEFAULT_PLUGINS)
    wanted = [s.strip() for s in selection.split(",") if s.strip()]
    by_key = {p.key: p for p in DEFAULT_PLUGINS}
    by_name = {p.name: p for p in DEFAULT_PLUGINS}
    chosen, unknown = [], []
    for w in wanted:
        spec = by_key.get(w) or by_name.get(w)
        (chosen if spec else unknown).append(spec or w)
    if unknown:
        raise SystemExit(f"error: unknown plugin(s): {', '.join(unknown)} "
                         f"(see `memtriage plugins`)")
    return chosen


def cmd_analyze(args: argparse.Namespace) -> int:
    plugins = _select_plugins(args.plugins)
    config = _load_config_or_exit(args.config)
    print(f"memtriage {__version__}: analyzing {args.image} -> {args.output}")

    def started(i, total, spec):
        print(f"  [{i + 1}/{total}] {spec.name:<34}", end="", flush=True)

    def done(i, total, result):
        if result.ok:
            print(f"ok    {result.rows:>6} rows  {result.duration_s:6.1f}s")
        else:
            print(f"FAIL  {result.error}")

    try:
        outcome = run_analysis(Path(args.image), Path(args.output), plugins, vol=args.vol,
                               config=config, timeout_s=args.timeout, overwrite=args.force,
                               on_plugin_start=started, on_plugin_done=done)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except CaseExistsError as exc:
        print(f"error: {exc}; use --force to overwrite", file=sys.stderr)
        return 2

    n = len(outcome.results)
    print(f"\n{n - outcome.failures}/{n} plugins succeeded.")
    _print_parse_summary(outcome.loaded)
    _print_scores(outcome.loaded, args.top)
    loaded = outcome.loaded
    raw = [r for r in loaded.snapshot.regions
           if r.dump_file and (loaded.root / r.dump_file).is_file()]
    high = set(_pids_for(loaded, None, "high"))
    raw_high = [r for r in raw if r.pid in high]
    if raw_high:
        print(f"\n{len(raw_high)} extracted memory region(s) from critical/high processes are "
              f"in {loaded.root / 'dumps'} as raw files. To defang them (reversible):\n"
              f"  memtriage quarantine {loaded.root} --severity high")
    elif raw:
        print(f"\n{len(raw)} extracted memory region(s) are in {loaded.root / 'dumps'} as raw "
              f"files (none from critical/high processes). To defang a process's regions:\n"
              f"  memtriage quarantine {loaded.root} --pid PID")
    return 1 if outcome.failures == n else 0


def _load_config_or_exit(path: str | None) -> dict:
    try:
        return load_config(Path(path) if path else None)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: scoring config: {exc}") from exc


def _print_parse_summary(loaded: LoadedCase) -> None:
    snap = loaded.snapshot
    hidden = sum(1 for p in snap.processes.values() if p.sources == {"psscan"})
    unlinked = sum(1 for m in snap.modules if m.unlinked)
    external = sum(1 for c in snap.connections if c.is_external)
    print(f"Parsed into {loaded.root / 'snapshot.json'}:")
    print(f"  {len(snap.processes):>5} processes ({hidden} seen only by psscan)")
    print(f"  {len(snap.regions):>5} injected-code regions (malfind)")
    print(f"  {len(snap.hollowing):>5} hollowing notes")
    print(f"  {len(snap.masquerades):>5} PEB masquerade rows")
    print(f"  {len(snap.ghosting):>5} ghosting rows")
    print(f"  {unlinked:>5} unlinked modules of {len(snap.modules)}")
    print(f"  {external:>5} external connections of {len(snap.connections)}")


def _print_scores(loaded: LoadedCase, top: int) -> None:
    result, config = loaded.scores, loaded.config
    flagged = [f for f in result.findings if f.score > 0]
    print(f"\nScored into {loaded.root / 'findings.json'}: "
          f"{len(flagged)} of {len(result.findings)} processes flagged.")
    if result.skipped_rules:
        print("  Not checked (plugin failed or missing): " + ", ".join(
            f"{rule} [{'/'.join(missing)}]" for rule, missing in result.skipped_rules.items()))
    for f in flagged[:top]:
        print(f"\n  {f.score:>3}  {severity(f.score, config).upper():<8} "
              f"{f.process.name} (PID {f.process.pid})")
        for s in f.signals:
            print(f"        +{s.weight:<3} {s.reason}")
    if len(flagged) > top:
        print(f"\n  ... {len(flagged) - top} more in findings.json")


def _load_or_exit(path: str, config: dict | None = None) -> LoadedCase:
    try:
        return load_case(Path(path), config)
    except FileNotFoundError as exc:
        raise SystemExit(f"error: {exc}") from exc


def cmd_parse(args: argparse.Namespace) -> int:
    _print_parse_summary(_load_or_exit(args.case))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case, _load_config_or_exit(args.config))
    _print_scores(loaded, args.top)
    return 0


SEVERITY_LEVELS = ["low", "medium", "high", "critical"]


def _pids_for(loaded: LoadedCase, pids: list[int] | None, level: str | None) -> list[int]:
    if pids:
        return pids
    keep = set(SEVERITY_LEVELS[SEVERITY_LEVELS.index(level or "high"):])
    return [f.process.pid for f in loaded.scores.findings
            if severity(f.score, loaded.config) in keep]


def cmd_quarantine(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    if args.list:
        entries = list_quarantine(loaded.root)
        for e in entries:
            print(f"PID {e.pid:<6} {e.process or '':<16} {e.original}  sha256 {e.sha256}")
        print(f"{len(entries)} quarantined region(s) in {loaded.root / 'quarantine'}")
        return 0
    done = []
    for pid in _pids_for(loaded, args.pid, args.severity):
        finding = next((f for f in loaded.scores.findings if f.process.pid == pid), None)
        reason = (f"score {finding.score}: " + "; ".join(s.id for s in finding.signals)
                  if finding else None)
        try:
            done += quarantine_process(loaded.root, loaded.snapshot, pid, reason)
        except QuarantineError as exc:
            print(f"error: PID {pid}: {exc}", file=sys.stderr)
    for e in done:
        print(f"quarantined  PID {e.pid:<6} {e.original} -> {e.quarantined}")
    print(f"{len(done)} region(s) quarantined. This only affects files in the case folder, "
          f"not the computer the image came from.")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    if args.all:
        pids = sorted({e.pid for e in list_quarantine(loaded.root) if e.pid is not None})
    elif args.pid:
        pids = args.pid
    else:
        raise SystemExit("error: give --pid N (repeatable) or --all")
    done = []
    for pid in pids:
        try:
            done += restore_process(loaded.root, loaded.snapshot, pid)
        except QuarantineError as exc:
            print(f"error: PID {pid}: {exc}", file=sys.stderr)
    for e in done:
        print(f"restored     PID {e.pid:<6} {e.original}")
    print(f"{len(done)} region(s) restored as raw files (they may contain working malware).")
    return 0


def cmd_default_config(_args: argparse.Namespace) -> int:
    sys.stdout.write(default_config_text())
    return 0


def cmd_plugins(_args: argparse.Namespace) -> int:
    for spec in DEFAULT_PLUGINS:
        extra = " ".join(spec.args)
        print(f"{spec.key:<16}{spec.name} {extra}".rstrip())
    return 0


def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from memtriage.gui.app import main as gui_main
    except ImportError:
        raise SystemExit('error: the desktop app needs PySide6: pip install "memtriage[gui]"')
    return gui_main([args.case] if args.case else [])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="memtriage", description=__doc__)
    parser.add_argument("--version", action="version", version=f"memtriage {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze", help="run Volatility plugins over an image into a case folder")
    p.add_argument("image", help="memory image (.raw, .vmem, .mem, .dmp, ...)")
    p.add_argument("-o", "--output", required=True, help="case folder to create")
    p.add_argument("--plugins", help="comma-separated plugin keys or names (default: all)")
    p.add_argument("--vol", help="Volatility 3 executable or vol.py (default: auto-detect)")
    p.add_argument("--timeout", type=float, default=None, help="per-plugin timeout in seconds")
    p.add_argument("--force", action="store_true", help="overwrite an existing case folder")
    p.add_argument("--config", help="scoring.yaml to merge over the defaults")
    p.add_argument("--top", type=int, default=10, help="flagged processes to print (default 10)")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("parse", help="re-parse a case's saved plugin output (no Volatility run)")
    p.add_argument("case", help="case folder")
    p.set_defaults(func=cmd_parse)

    p = sub.add_parser("score", help="score a case's processes and write findings.json")
    p.add_argument("case", help="case folder")
    p.add_argument("--config", help="scoring.yaml to merge over the defaults")
    p.add_argument("--top", type=int, default=10, help="flagged processes to print (default 10)")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser(
        "quarantine", help="defang extracted malware memory in a case (reversible)",
        description="Defang the memory regions memtriage extracted into CASE/dumps so they "
                    "can't run and antivirus won't delete them. Reversible with `restore`. "
                    "Does not touch the computer the memory image came from.")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="process to quarantine (repeatable)")
    p.add_argument("--severity", choices=SEVERITY_LEVELS, default=None,
                   help="quarantine every process at or above this severity (default: high)")
    p.add_argument("--list", action="store_true", help="list what is quarantined")
    p.set_defaults(func=cmd_quarantine)

    p = sub.add_parser("restore", help="turn quarantined regions back into raw files")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="process to restore (repeatable)")
    p.add_argument("--all", action="store_true", help="restore everything")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("default-config", help="print the default scoring.yaml to customize")
    p.set_defaults(func=cmd_default_config)

    p = sub.add_parser("plugins", help="list the Volatility plugins memtriage runs")
    p.set_defaults(func=cmd_plugins)

    p = sub.add_parser("gui", help="open the desktop app (same as memtriage-gui)")
    p.add_argument("case", nargs="?", help="case folder to open")
    p.set_defaults(func=cmd_gui)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
