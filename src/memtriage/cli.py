"""Command-line interface: ``memtriage analyze`` / ``plugins`` / ``serve``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from memtriage import __version__
from memtriage.case import Case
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
    _parse_case(case)
    return 1 if failures == len(plugins) else 0


def _parse_case(case: Case) -> None:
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


def cmd_parse(args: argparse.Namespace) -> int:
    case = Case(Path(args.case))
    if not case.exists():
        print(f"error: no case at {case.root} (missing manifest.json)", file=sys.stderr)
        return 2
    _parse_case(case)
    return 0


def cmd_plugins(_args: argparse.Namespace) -> int:
    for spec in DEFAULT_PLUGINS:
        extra = " ".join(spec.args)
        print(f"{spec.key:<16}{spec.name} {extra}".rstrip())
    return 0


def cmd_serve(_args: argparse.Namespace) -> int:
    print("memtriage serve: the web UI is not built yet (roadmap step 4).", file=sys.stderr)
    return 2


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
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("parse", help="re-parse a case's saved plugin output (no Volatility run)")
    p.add_argument("case", help="case folder")
    p.set_defaults(func=cmd_parse)

    p = sub.add_parser("plugins", help="list the Volatility plugins memtriage runs")
    p.set_defaults(func=cmd_plugins)

    p = sub.add_parser("serve", help="browse a case in the local web UI (not built yet)")
    p.add_argument("case", help="case folder")
    p.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
