"""Command-line interface: ``memtriage analyze`` / ``plugins`` / ``serve``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from memtriage import __version__
from memtriage.case import Case
from memtriage.models import Snapshot
from memtriage.scoring import default_config_text, load_config, score_snapshot, severity
from memtriage.volparse import build_snapshot
from memtriage.volrunner import DEFAULT_PLUGINS, resolve_vol_command, run_plugin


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
    image = Path(args.image)
    if not image.is_file():
        print(f"error: memory image not found: {image}", file=sys.stderr)
        return 2

    case = Case(Path(args.output))
    if case.exists() and not args.force:
        print(f"error: {case.root} already holds a case; use --force to overwrite",
              file=sys.stderr)
        return 2

    plugins = _select_plugins(args.plugins)
    config = _load_config_or_exit(args.config)  # fail on a bad config before the slow part
    vol_cmd = resolve_vol_command(args.vol)
    manifest = case.create(image)
    print(f"memtriage {__version__}: analyzing {image} -> {case.root}")

    failures = 0
    for spec in plugins:
        print(f"  {spec.name:<28}", end="", flush=True)
        result = run_plugin(spec, image, case.raw_dir, case.dump_dir, case.log_dir,
                            vol_cmd, timeout_s=args.timeout, case_root=case.root)
        manifest["plugins"].append(result.to_dict())
        case.write_manifest(manifest)
        if result.ok:
            print(f"ok    {result.rows:>6} rows  {result.duration_s:6.1f}s")
        else:
            failures += 1
            print(f"FAIL  {result.error}")

    print(f"\n{len(plugins) - failures}/{len(plugins)} plugins succeeded.")
    snap = _parse_case(case)
    _score_case(case, snap, config, args.top)
    return 1 if failures == len(plugins) else 0


def _load_config_or_exit(path: str | None) -> dict:
    try:
        return load_config(Path(path) if path else None)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: scoring config: {exc}") from exc


def _parse_case(case: Case) -> Snapshot:
    manifest = case.read_manifest()
    plugin_ok = {p["key"]: p["ok"] for p in manifest.get("plugins", [])}
    snap = build_snapshot(case.root, plugin_ok=plugin_ok)
    case.write_json("snapshot.json", snap.to_dict())

    hidden = sum(1 for p in snap.processes.values() if p.sources == {"psscan"})
    unlinked = sum(1 for m in snap.modules if m.unlinked)
    external = sum(1 for c in snap.connections if c.is_external)
    print(f"Parsed into {case.root / 'snapshot.json'}:")
    print(f"  {len(snap.processes):>5} processes ({hidden} seen only by psscan)")
    print(f"  {len(snap.regions):>5} injected-code regions (malfind)")
    print(f"  {len(snap.hollowing):>5} hollowing notes")
    print(f"  {len(snap.masquerades):>5} PEB masquerade rows")
    print(f"  {len(snap.ghosting):>5} ghosting rows")
    print(f"  {unlinked:>5} unlinked modules of {len(snap.modules)}")
    print(f"  {external:>5} external connections of {len(snap.connections)}")
    return snap


def _score_case(case: Case, snap: Snapshot, config: dict, top: int) -> None:
    result = score_snapshot(snap, config)
    case.write_json("findings.json", result.to_dict())

    flagged = [f for f in result.findings if f.score > 0]
    print(f"\nScored into {case.root / 'findings.json'}: "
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


def _open_case(path: str) -> Case:
    case = Case(Path(path))
    if not case.exists():
        raise SystemExit(f"error: no case at {case.root} (missing manifest.json)")
    return case


def cmd_parse(args: argparse.Namespace) -> int:
    _parse_case(_open_case(args.case))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    case = _open_case(args.case)
    config = _load_config_or_exit(args.config)
    if not (case.root / "snapshot.json").exists() or args.reparse:
        snap = _parse_case(case)
    else:
        manifest = case.read_manifest()
        snap = build_snapshot(case.root, {p["key"]: p["ok"] for p in manifest["plugins"]})
    _score_case(case, snap, config, args.top)
    return 0


def cmd_default_config(_args: argparse.Namespace) -> int:
    sys.stdout.write(default_config_text())
    return 0


def cmd_plugins(_args: argparse.Namespace) -> int:
    for spec in DEFAULT_PLUGINS:
        extra = " ".join(spec.args)
        print(f"{spec.key:<16}{spec.name} {extra}".rstrip())
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import threading
    import webbrowser

    import uvicorn

    from memtriage.web.app import create_app

    case = _open_case(args.case)
    if not (case.root / "findings.json").exists():
        print(f"note: {case.root} has no findings.json yet; run `memtriage score "
              f"{case.root}` (the page will say so too).", file=sys.stderr)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"warning: listening on {args.host} makes this case (process lists, command "
              f"lines, memory bytes) readable by anyone who can reach this machine.",
              file=sys.stderr)

    url = f"http://{'localhost' if args.host in ('127.0.0.1', '::1') else args.host}:{args.port}/"
    print(f"memtriage: serving {case.root} at {url}  (Ctrl+C to stop)")
    if args.open:
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    uvicorn.run(create_app(case.root), host=args.host, port=args.port, log_level="warning")
    return 0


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
    p.add_argument("--reparse", action="store_true", help="re-parse raw output first")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("default-config", help="print the default scoring.yaml to customize")
    p.set_defaults(func=cmd_default_config)

    p = sub.add_parser("plugins", help="list the Volatility plugins memtriage runs")
    p.set_defaults(func=cmd_plugins)

    p = sub.add_parser("serve", help="browse a case in the local web UI")
    p.add_argument("case", help="case folder")
    p.add_argument("--host", default="127.0.0.1",
                   help="address to listen on (default 127.0.0.1: this machine only)")
    p.add_argument("--port", type=int, default=8000, help="port (default 8000)")
    p.add_argument("--open", action="store_true", help="open the page in your browser")
    p.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
