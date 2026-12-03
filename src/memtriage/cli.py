"""Command-line interface: ``memtriage analyze`` / ``score`` / ``gui`` / ..."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from memtriage import __version__
from memtriage.pipeline import (
    CaseExistsError,
    LoadedCase,
    extract_executables,
    load_case,
    run_analysis,
    set_baseline,
    set_iocs,
)
from memtriage.quarantine import (
    QuarantineError,
    delete_process,
    dumped_regions,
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
    if args.baseline:
        _baseline_or_exit(args.baseline)  # fail before the slow part
    if args.iocs:
        _iocs_or_exit(args.iocs)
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
                               on_plugin_start=started, on_plugin_done=done,
                               extract_level=None if args.extract == "none" else args.extract,
                               ghidra_dir=_ghidra_or_exit(args),
                               on_ghidra_progress=_ghidra_progress, yara_dirs=args.yara)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except CaseExistsError as exc:
        print(f"error: {exc}; use --force to overwrite", file=sys.stderr)
        return 2

    n = len(outcome.results)
    print(f"\n{n - outcome.failures}/{n} plugins succeeded.")
    if outcome.file_analysis is not None:
        print(f"Analyzed {outcome.file_analysis.files} extracted file(s) (imports, strings, "
              f"YARA).")
        _print_yara(outcome.file_analysis.yara)
        _print_ghidra(outcome.file_analysis.ghidra)
    if args.baseline and outcome.loaded is not None:
        set_baseline(outcome.loaded.root, args.baseline)
    if args.iocs and outcome.loaded is not None:
        set_iocs(outcome.loaded.root, args.iocs)
        outcome.loaded = load_case(outcome.loaded.root, config)
    _print_parse_summary(outcome.loaded)
    _print_scores(outcome.loaded, args.top)
    loaded = outcome.loaded
    if outcome.extraction is not None:
        ex = outcome.extraction
        got = [e for e in loaded.snapshot.executables]
        level = "critical" if args.extract == "critical" else f"{args.extract}-or-worse"
        print(f"\nExtracted {len(got)} executable(s) of {level} processes"
              + ("" if ex.ok else f" (failed: {ex.error})") + ".")
    raw_by_pid = {p: dumped_regions(loaded.root, loaded.snapshot, p)[0]
                  for p in loaded.snapshot.processes}
    high = set(_pids_for(loaded, None, "high"))
    raw_high = sum(n for p, n in raw_by_pid.items() if p in high)
    raw_all = sum(raw_by_pid.values())
    if raw_high:
        print(f"\n{raw_high} extracted file(s) from critical/high processes are in "
              f"{loaded.root / 'dumps'} as raw files that may be working malware. To defang "
              f"them (reversible):\n  memtriage quarantine {loaded.root} --severity high")
    elif raw_all:
        print(f"\n{raw_all} extracted file(s) are in {loaded.root / 'dumps'} as raw files "
              f"(none from critical/high processes). To defang a process's files:\n"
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
    print(f"  {len(snap.commands):>5} typed console commands")
    print(f"  {len(snap.tasks):>5} scheduled tasks")


def _print_scores(loaded: LoadedCase, top: int) -> None:
    result, config = loaded.scores, loaded.config
    flagged = [f for f in result.findings if f.score > 0]
    print(f"\nScored into {loaded.root / 'findings.json'}: "
          f"{len(flagged)} of {len(result.findings)} processes flagged.")
    bdiff = loaded.snapshot.baseline_diff
    if bdiff is not None:
        counts = ", ".join(f"{n} {what}" for what, n in bdiff.counts().items() if n)
        print(f"  Compared with baseline {loaded.manifest['baseline']['path']}: "
              f"{counts or 'nothing new'}.")
        if bdiff.os_mismatch:
            print(f"  WARNING: {bdiff.os_mismatch}")
    elif (loaded.manifest.get("baseline") or {}).get("error"):
        print(f"  Baseline could not be loaded: {loaded.manifest['baseline']['error']}")
    if result.skipped_rules:
        print("  Not checked (plugin failed or missing): " + ", ".join(
            f"{rule} [{'/'.join(missing)}]" for rule, missing in result.skipped_rules.items()))
    for f in flagged[:top]:
        print(f"\n  {f.score:>3}  {severity(f.score, config).upper():<8} "
              f"{f.process.name} (PID {f.process.pid})")
        for s in f.signals:
            tech = f"  [{', '.join(s.attack)}]" if s.attack else ""
            print(f"        +{s.weight:<3} {s.reason}{tech}")
    if len(flagged) > top:
        print(f"\n  ... {len(flagged) - top} more in findings.json")
    if result.system:
        print(f"\nSystem findings (not tied to one running process): {len(result.system)}")
        for sf in result.system:
            tech = f"  [{', '.join(sf.attack)}]" if sf.attack else ""
            print(f"   {sf.weight:>3}  {severity(sf.weight, config).upper():<8} {sf.reason}"
                  f"{tech}")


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
        print(f"{len(entries)} quarantined file(s) in {loaded.root / 'quarantine'}")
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
    print(f"{len(done)} file(s) quarantined. This only affects files in the case folder, "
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
    print(f"{len(done)} file(s) restored as raw files (they may contain working malware).")
    return 0


def cmd_timeline(args: argparse.Namespace) -> int:
    from memtriage.timeline import export_timeline
    loaded = _load_or_exit(args.case)
    fmt = args.format
    default_name = "timeline.csv" if fmt == "l2tcsv" else "timeline.jsonl"
    out = Path(args.output) if args.output else loaded.root / default_name
    for m in args.merge or []:
        if not Path(m).is_file():
            raise SystemExit(f"error: no timeline file at {m}")
    ours, total = export_timeline(loaded, out, fmt=fmt, merge=[Path(m) for m in args.merge or []])
    merged = f" (+{total - ours} merged)" if total != ours else ""
    print(f"Wrote {total} events to {out}: {ours} from memtriage{merged}.")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from memtriage.report import build_report
    loaded = _load_or_exit(args.case, _load_config_or_exit(args.config))
    out = Path(args.output) if args.output else loaded.root / "report.html"
    html_text = build_report(loaded, include_clean=args.all, analyst=args.analyst)
    if out.suffix.lower() == ".pdf":
        try:
            from memtriage.report_pdf import html_to_pdf
        except ImportError:
            raise SystemExit('error: PDF output needs PySide6: pip install "memtriage[gui]" '
                             "(or write .html and print it to PDF from a browser)")
        html_to_pdf(html_text, out)
    else:
        out.write_text(html_text, encoding="utf-8")
    print(f"Wrote {out}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    if args.quarantined:
        pids = sorted({e.pid for e in list_quarantine(loaded.root) if e.pid is not None})
    elif args.pid:
        pids = args.pid
    else:
        raise SystemExit("error: give --pid N (repeatable) or --quarantined")
    targets = {p: sum(dumped_regions(loaded.root, loaded.snapshot, p)) for p in pids}
    targets = {p: n for p, n in targets.items() if n}
    if not targets:
        print("Nothing to delete.")
        return 0
    total = sum(targets.values())
    print(f"About to permanently delete {total} extracted file(s) of PID(s) "
          f"{', '.join(map(str, targets))}. This cannot be undone; fingerprints and analysis "
          f"are kept.")
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("error: refusing to delete without confirmation; add --yes")
        if input("Type 'delete' to confirm: ").strip().lower() != "delete":
            print("Cancelled; nothing was deleted.")
            return 1
    done = []
    for pid in targets:
        try:
            done += delete_process(loaded.root, loaded.snapshot, pid, reason="deleted by analyst")
        except QuarantineError as exc:
            print(f"error: PID {pid}: {exc}", file=sys.stderr)
    for e in done:
        print(f"deleted      PID {e.pid:<6} {e.original}  sha256 {e.sha256}")
    print(f"{len(done)} file(s) deleted; fingerprints kept in quarantine/log.jsonl.")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    pids = _pids_for(loaded, args.pid, args.severity)
    if not pids:
        print("No processes match; nothing to extract.")
        return 0
    result = extract_executables(loaded.root, pids, vol=args.vol, timeout_s=args.timeout)
    if not result.ok:
        print(f"error: extraction failed: {result.error}", file=sys.stderr)
        return 1
    loaded = load_case(loaded.root, loaded.config)
    for e in loaded.snapshot.executables:
        if e.pid in pids:
            print(f"extracted    PID {e.pid:<6} {e.process:<16} {e.dump_file}")
    print(f"These are raw executables that may be working malware. To defang them "
          f"(reversible):\n  memtriage quarantine {loaded.root} "
          + " ".join(f"--pid {p}" for p in pids))
    return 0


def _ghidra_or_exit(args) -> Path | None:
    if not getattr(args, "ghidra", False):
        return None
    from memtriage.ghidra import find_ghidra, pyghidra_installed
    found = find_ghidra(args.ghidra_dir)
    if found is None:
        raise SystemExit("error: Ghidra not found. Install Ghidra 12+ and pass --ghidra-dir "
                         "or set GHIDRA_INSTALL_DIR.")
    if not pyghidra_installed():
        raise SystemExit("error: PyGhidra is not installed (pip install pyghidra, or install "
                         "it from Ghidra's Ghidra/Features/PyGhidra/pypkg/dist folder).")
    return found


def _ghidra_progress(i, n, f):
    print(f"  Ghidra [{i + 1}/{n}] {f}", flush=True)


def _print_yara(ruleset) -> None:
    if ruleset is None:
        return
    print(f"YARA: {ruleset.count} rule(s) from {len(ruleset.files)} file(s).")
    for path, err in ruleset.errors.items():
        print(f"  skipped {path}: {err}", file=sys.stderr)


def _print_ghidra(run) -> None:
    if run is None:
        return
    if run.ok:
        failed = f", {len(run.failed)} failed" if run.failed else ""
        print(f"Ghidra analyzed {run.files} file(s) in {run.seconds:.0f}s{failed}.")
    else:
        print(f"Ghidra did not finish: {run.error}", file=sys.stderr)


def cmd_files(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    ghidra_dir = _ghidra_or_exit(args)
    from memtriage.pipeline import analyze_files
    result = analyze_files(loaded.root, args.pid, ghidra_dir=ghidra_dir,
                           config=loaded.config, on_ghidra_progress=_ghidra_progress,
                           yara_dirs=args.yara)
    print(f"Analyzed {result.files} extracted file(s) (imports, strings, YARA).")
    _print_yara(result.yara)
    _print_ghidra(result.ghidra)
    _print_scores(load_case(loaded.root, loaded.config), args.top)
    return 0


def cmd_lookup(args: argparse.Namespace) -> int:
    from memtriage.lookup import keys_from_env
    from memtriage.pipeline import analyze_files, lookup_files

    loaded = _load_or_exit(args.case)
    keys = keys_from_env()
    if args.vt_key:
        keys["virustotal"] = args.vt_key
    if args.mb_key:
        keys["malwarebazaar"] = args.mb_key
    if args.no_vt:
        keys.pop("virustotal", None)
    if args.no_mb:
        keys.pop("malwarebazaar", None)
    if not keys:
        print("error: no API keys. Fingerprint lookups need a free key from VirusTotal "
              "(VT_API_KEY) and/or abuse.ch MalwareBazaar (MALWAREBAZAAR_API_KEY).",
              file=sys.stderr)
        return 2
    pids = set(args.pid) if args.pid else None
    files = [f for f in loaded.snapshot.files if pids is None or f.pid in pids]
    if not files:
        analyze_files(loaded.root, sorted(pids) if pids else None, config=loaded.config)
        loaded = load_case(loaded.root, loaded.config)
        files = [f for f in loaded.snapshot.files if pids is None or f.pid in pids]
    if not files:
        print("No extracted files to look up. Extract some first: memtriage extract CASE "
              "--pid PID", file=sys.stderr)
        return 1
    hashes = {f.sha256 for f in files}
    imphashes = {f.imphash for f in files if f.imphash}
    names = {"virustotal": "VirusTotal", "malwarebazaar": "MalwareBazaar"}
    print(f"Will send {len(hashes)} SHA-256 fingerprint(s)"
          + (f" and {len(imphashes)} import hash(es)" if imphashes and
             "malwarebazaar" in keys else "")
          + f" to {' and '.join(names[k] for k in sorted(keys))}. No file contents are sent.")
    if not args.yes:
        if not sys.stdin.isatty():
            print("error: pass --yes to confirm when not running interactively",
                  file=sys.stderr)
            return 2
        if input("Continue? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing sent.")
            return 1

    def progress(done, total, what):
        print(f"  [{done}/{total}] {what}", flush=True)

    run = lookup_files(loaded.root, keys, sorted(pids) if pids else None,
                       on_progress=progress)
    print(f"Sent {run.queried} lookup(s) for {run.files} file(s).")
    for provider, why in run.stopped.items():
        print(f"  {names.get(provider, provider)} stopped: {why}", file=sys.stderr)
    for err in run.errors[:5]:
        print(f"  error: {err}", file=sys.stderr)
    loaded = load_case(loaded.root, loaded.config)
    _print_lookups(loaded.snapshot.files if pids is None else
                   [f for f in loaded.snapshot.files if f.pid in pids])
    _print_scores(loaded, args.top)
    return 0


def _print_lookups(files) -> None:
    for f in files:
        lk = f.lookups or {}
        parts = []
        vt = lk.get("virustotal") or {}
        if vt.get("found"):
            parts.append(f"VirusTotal {vt.get('malicious', 0)}/{vt.get('engines', '?')}"
                         + (f" {vt['label']}" if vt.get("label") else ""))
        elif "found" in vt:
            parts.append("VirusTotal: unknown")
        mb = lk.get("malwarebazaar") or {}
        if mb.get("found"):
            parts.append(f"MalwareBazaar: {mb.get('signature') or 'known sample'}")
        elif "found" in mb:
            parts.append("MalwareBazaar: unknown")
        imp = lk.get("malwarebazaar_imphash") or {}
        if imp.get("found"):
            fams = ", ".join(f"{k} x{v}" for k, v in (imp.get("signatures") or {}).items())
            parts.append(f"imphash: {imp.get('samples')} sample(s)"
                         + (f" ({fams})" if fams else ""))
        if parts:
            print(f"  {f.pid:>6} {f.file.rsplit('/', 1)[-1]}: {'; '.join(parts)}")


def cmd_attack(args: argparse.Namespace) -> int:
    from memtriage import attack

    loaded = _load_or_exit(args.case, _load_config_or_exit(args.config))
    techniques = attack.observed(loaded.scores, min_score=args.min_score)
    if not techniques:
        print("No ATT&CK techniques: nothing flagged.")
    for o in techniques:
        print(f"  {o.technique:<10} {o.name}")
        print(f"             {', '.join(o.tactics)} | top score {o.score} | "
              f"PIDs {', '.join(map(str, o.pids)) or '-'}")
    if args.output:
        image = Path(loaded.manifest.get("image", {}).get("path", "")).name or loaded.root.name
        out = attack.write_layer(loaded.scores, Path(args.output), f"memtriage: {image}",
                                 f"Techniques suggested by memtriage's evidence in {image}.")
        print(f"\nATT&CK Navigator layer written to {out} (open it at "
              "https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer).")
    return 0


def cmd_stix(args: argparse.Namespace) -> int:
    from memtriage import stix

    loaded = _load_or_exit(args.case, _load_config_or_exit(args.config))
    out = Path(args.output or loaded.root / "indicators.stix.json")
    try:
        path, bundle = stix.write_bundle(loaded, out, min_score=args.min_score, tlp=args.tlp)
    except ValueError as exc:
        raise SystemExit(f"error: {exc}") from exc
    counts = stix.summary(bundle)
    print(f"STIX 2.1 bundle written to {path} (TLP:{args.tlp.upper()}): "
          f"{counts.get('indicator', 0)} indicator(s), {counts.get('malware', 0)} malware "
          f"famil{'y' if counts.get('malware', 0) == 1 else 'ies'}, "
          f"{counts.get('attack-pattern', 0)} ATT&CK technique(s).")
    for o in bundle["objects"]:
        if o["type"] == "indicator":
            print(f"  {o['pattern']}")
    if not counts.get("indicator"):
        print(f"  No process scored {args.min_score} or more; lower --min-score to include "
              "weaker findings.")
    return 0


def _baseline_or_exit(source: str):
    from memtriage import baseline
    try:
        return baseline.load(source)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: cannot use baseline {source}: {exc}") from exc


def cmd_baseline_create(args: argparse.Namespace) -> int:
    from memtriage import baseline
    for c in args.cases:
        _load_or_exit(c)  # clear error for a non-case folder
    base = baseline.create(args.cases)
    out = base.save(Path(args.output))
    print(f"Baseline written to {out}: {base.summary()}.")
    if base.signals:
        print("Signals these clean images raise anyway (discounted when comparing):")
        for key in sorted(base.signals):
            rule, proc, detail = key.split("|", 2)
            print(f"  {rule} in {proc}" + (f" ({detail})" if detail else ""))
    return 0


def cmd_baseline_set(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    _baseline_or_exit(args.baseline)
    set_baseline(loaded.root, args.baseline)
    loaded = load_case(loaded.root, loaded.config)
    _print_baseline_diff(loaded, args.limit)
    _print_scores(loaded, args.top)
    return 0


def cmd_baseline_clear(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    set_baseline(loaded.root, None)
    print("No longer comparing with a baseline.")
    _print_scores(load_case(loaded.root, loaded.config), args.top)
    return 0


def cmd_baseline_show(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    if loaded.snapshot.baseline_diff is None:
        print("This case isn't compared with a baseline. Set one with: memtriage baseline "
              "set CASE BASELINE.json")
        return 1
    _print_baseline_diff(loaded, args.limit)
    return 0


def _print_baseline_diff(loaded: LoadedCase, limit: int) -> None:
    d, snap = loaded.snapshot.baseline_diff, loaded.snapshot
    base = loaded.snapshot.baseline
    print(f"Baseline: {loaded.manifest['baseline']['path']}\n  {base.summary()}")
    if d.os_mismatch:
        print(f"  WARNING: {d.os_mismatch}")

    def section(title, rows):
        print(f"\n{title}: {len(rows)}")
        for row in rows[:limit]:
            print(f"  {row}")
        if len(rows) > limit:
            print(f"  ... {len(rows) - limit} more (--limit)")

    section("New programs", [f"{name} (PID {pid}): {path}" for pid, name, path
                             in d.new_processes])
    section("New parent/child pairs", [f"{name} (PID {pid}) started by {parent}"
                                       for pid, name, parent in d.new_parents])
    section("New DLLs in familiar programs", [
        f"{snap.processes[pid].name} (PID {pid}): {dll}"
        for pid, dlls in d.new_modules.items() for dll in dlls])
    section("New or changed services", [
        f"{name}: {prog}{' (program changed)' if changed else ''}"
        for name, prog, changed in d.new_services])
    section("New autostart entries", [f"{a.name}: {a.data} ({a.key})"
                                      for a in d.new_autostarts])
    section("New listening ports", [f"{owner} (PID {pid}): {proto} {port}"
                                    for pid, owner, proto, port in d.new_listeners])
    section("New scheduled tasks", [f"{t.name}: {t.command or 'trigger ' + (t.trigger or '?')}"
                                    for t in d.new_tasks])


def _iocs_or_exit(paths):
    from memtriage import iocs
    try:
        return iocs.load(paths)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: cannot read indicator list: {exc}") from exc


def _print_hits(hits, limit: int, indent: str = "  ") -> None:
    by_ind: dict[str, list] = {}
    for h in hits:
        by_ind.setdefault(h.indicator.id, []).append(h)
    for n, group in enumerate(by_ind.values()):
        if n >= limit:
            print(f"{indent}... {len(by_ind) - limit} more indicator(s) matched (--limit)")
            break
        ind = group[0].indicator
        print(f"{indent}{ind.name}  [{Path(ind.source).name}]")
        for h in group[:5]:
            print(f"{indent}    {h.what}")
        if len(group) > 5:
            print(f"{indent}    ... {len(group) - 5} more")


def cmd_iocs_add(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    entry = loaded.manifest.get("iocs") or {}
    paths = list(dict.fromkeys([*(entry.get("paths") or []),
                                *(str(Path(p).resolve()) for p in args.lists)]))
    _iocs_or_exit(paths)
    set_iocs(loaded.root, paths)
    loaded = load_case(loaded.root, loaded.config)
    snap = loaded.snapshot
    print(f"Checking against {snap.iocs.summary()}.")
    print(f"{len({h.indicator.id for h in snap.ioc_hits})} indicator(s) matched:")
    _print_hits(snap.ioc_hits, args.limit)
    _print_scores(loaded, args.top)
    return 0


def cmd_iocs_show(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    entry, snap = loaded.manifest.get("iocs"), loaded.snapshot
    if not entry:
        print("This case isn't checked against indicator lists. Add one with: memtriage "
              "iocs add CASE LIST")
        return 1
    if entry.get("error"):
        print(f"The indicator lists could not be read: {entry['error']}")
        return 1
    print(f"Checking against {snap.iocs.summary()}:")
    for p in entry.get("paths") or []:
        print(f"  {p}")
    print(f"{len({h.indicator.id for h in snap.ioc_hits})} indicator(s) matched:")
    _print_hits(snap.ioc_hits, args.limit)
    return 0


def cmd_iocs_clear(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    set_iocs(loaded.root, None)
    print("No longer checking indicator lists.")
    _print_scores(load_case(loaded.root, loaded.config), args.top)
    return 0


def cmd_sweep(args: argparse.Namespace) -> int:
    """Read-only: check many cases against indicator lists without changing them."""
    from memtriage import iocs
    ind = _iocs_or_exit(args.lists)
    print(f"Sweeping {len(args.cases)} case(s) for {ind.summary()}.")
    results = []
    for c in args.cases:
        try:
            loaded = load_case(Path(c), write=False)
        except FileNotFoundError as exc:
            print(f"\n{c}: skipped ({exc})")
            continue
        hits = iocs.match_case(loaded, ind)
        matched = len({h.indicator.id for h in hits})
        results.append({"case": str(loaded.root), "matched": matched, "hits": [
            {"indicator": h.indicator.id, "name": h.indicator.name,
             "source": h.indicator.source, "pid": h.pid, "what": h.what} for h in hits]})
        print(f"\n{loaded.root.name}: " + (f"{matched} indicator(s) matched" if matched
                                            else "no match"))
        _print_hits(hits, args.limit, indent="    ")
    hit_cases = sum(1 for r in results if r["matched"])
    print(f"\n{hit_cases} of {len(results)} case(s) match at least one indicator.")
    if args.output:
        import json
        Path(args.output).write_text(json.dumps({"indicators": ind.summary(),
                                                 "lists": ind.sources, "cases": results},
                                                indent=1), encoding="utf-8")
        print(f"Results written to {args.output}")
    return 0


def cmd_commands(args: argparse.Namespace) -> int:
    loaded = _load_or_exit(args.case)
    snap, ok = loaded.snapshot, loaded.snapshot.plugin_ok
    concern = {(sf.evidence.get("host_pid"), sf.evidence.get("slot")):
               ", ".join(sf.evidence.get("matched") or [])
               for sf in loaded.scores.system if sf.id == "console_command"}
    if not ok.get("cmdhistory"):
        print("Typed commands: not collected for this case (re-analyze it with this "
              "memtriage version).")
    else:
        print(f"Typed commands: {len(snap.commands)}")
        for c in snap.commands:
            why = concern.get((c.pid, c.slot))
            print(f"  [{c.application or '?'} via {c.host} PID {c.pid}] {c.command}"
                  + (f"   <-- {why}" if why else ""))
    if not ok.get("schtasks"):
        print("\nScheduled tasks: not collected for this case.")
        return 0
    flagged = {sf.evidence.get("task"): sf for sf in loaded.scores.system
               if sf.id in ("suspicious_task", "baseline_new_task")}
    tasks = snap.tasks if args.all else [t for t in snap.tasks
                                         if t.name in flagged or t.action]
    print(f"\nScheduled tasks: {len(snap.tasks)}"
          + ("" if args.all else f" ({len(tasks)} shown: with a known program or flagged; "
                                 "--all for every task)"))
    if snap.tasks and not any(t.action for t in snap.tasks):
        print("  (Windows 7 or older: task programs are kept in files, not the registry.)")
    for t in tasks:
        line = f"  {t.name}"
        if t.command:
            line += f": {t.command}"
        line += f"  [trigger {t.trigger or '?'}; created {t.created or '?'}; " \
                f"last run {t.last_run or '?'}]"
        if t.name in flagged:
            line += f"   <-- {flagged[t.name].reason}"
        print(line)
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    from memtriage import compare
    config = load_config(Path(args.config)) if args.config else load_config()
    for c in (args.case_a, args.case_b):
        _load_or_exit(c, config)  # clear error for a non-case folder
    labels = [x.strip() for x in args.labels.split(",")] if args.labels else [None, None]
    if len(labels) != 2:
        raise SystemExit("error: --labels takes two names separated by a comma")
    comp = compare.compare_cases(args.case_a, args.case_b, config, label_a=labels[0],
                                 label_b=labels[1], min_score=args.min_score)
    a, b, limit = comp.label_a, comp.label_b, args.limit
    print(f"A: {a}  ({comp.os_a}, {comp.flagged_a} of {comp.processes_a} processes flagged)")
    print(f"B: {b}  ({comp.os_b}, {comp.flagged_b} of {comp.processes_b} processes flagged)")
    print(f"{comp.summary()}.")
    for note in ([comp.os_mismatch] if comp.os_mismatch else []) + comp.notes:
        print(f"  NOTE: {note}")

    def section(title, rows):
        print(f"\n{title}: {len(rows)}")
        for row in rows[:limit]:
            print(f"  {row}")
        if len(rows) > limit:
            print(f"  ... {len(rows) - limit} more (--limit)")

    section("Shared indicators (flagged processes in both)", [
        f"{compare.KINDS.get(i.kind, i.kind)}: {i.value}\n      {a}: {', '.join(i.where_a)}"
        f"\n      {b}: {', '.join(i.where_b)}" for i in comp.shared])

    def fmt(r):
        sa = "-" if r.score_a is None else r.score_a
        sb = "-" if r.score_b is None else r.score_b
        extra = []
        if r.new_signals and r.score_a is not None:
            extra.append("new: " + ", ".join(r.new_signals))
        if r.gone_signals and r.score_b is not None:
            extra.append("gone: " + ", ".join(r.gone_signals))
        return (f"{r.change:<9} {r.name:<20} {sa!s:>4} -> {sb!s:<4}"
                + (f"  ({'; '.join(extra)})" if extra else ""))

    section(f"Findings by process name (score in {a} -> {b}; '-' = not running)",
            [fmt(r) for r in comp.findings])
    for title, ch in (("programs", comp.programs), ("services", comp.services),
                      ("autostart entries", comp.autostarts),
                      ("listening ports", comp.listeners),
                      ("scheduled tasks", comp.tasks), ("typed commands", comp.commands)):
        if not ch.a and not ch.b:
            print(f"\n{title.capitalize()}: no difference")
            continue
        for label, rows in ((a, ch.a), (b, ch.b)):
            if rows:
                section(f"{title.capitalize()} only in {label}", rows)
    if args.output:
        out = Path(args.output)
        if out.suffix.lower() in (".html", ".htm"):
            compare.write_html(comp, out, config)
        else:
            compare.write_json(comp, out)
        print(f"\nComparison written to {out}")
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
    p.add_argument("--yara", action="append", metavar="DIR",
                   help="extra YARA rules folder or file (repeatable)")
    p.add_argument("--baseline", help="compare with this baseline (.json or clean case)")
    p.add_argument("--iocs", nargs="+", metavar="LIST",
                   help="check against indicator lists (STIX .json or text)")
    p.add_argument("--ghidra", action="store_true",
                   help="also analyze the extracted files with Ghidra (slower)")
    p.add_argument("--ghidra-dir", help="Ghidra install folder (default: auto-detect)")
    p.add_argument("--extract", choices=["critical", "high", "medium", "low", "none"],
                   default="high",
                   help="after scoring, extract the executables of processes at this severity "
                        "or worse (default: high; 'none' to skip)")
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
        description="Defang the files memtriage extracted into CASE/dumps (executables "
                    "and injected memory regions) so they "
                    "can't run and antivirus won't delete them. Reversible with `restore`. "
                    "Does not touch the computer the memory image came from.")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="process to quarantine (repeatable)")
    p.add_argument("--severity", choices=SEVERITY_LEVELS, default=None,
                   help="quarantine every process at or above this severity (default: high)")
    p.add_argument("--list", action="store_true", help="list what is quarantined")
    p.set_defaults(func=cmd_quarantine)

    p = sub.add_parser("restore", help="turn quarantined files back into raw files")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="process to restore (repeatable)")
    p.add_argument("--all", action="store_true", help="restore everything")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser(
        "timeline", help="export a Timesketch/Plaso timeline (optionally merged with Plaso)",
        description="Write the case's timestamped events (process starts and exits, "
                    "network connections, image capture time), with memtriage's scores, "
                    "reasons and tags, as Timesketch JSONL or Plaso l2tcsv. --merge folds "
                    "in a Plaso timeline (psort -o json_line) or Timesketch JSONL so disk "
                    "and memory events share one sorted timeline.")
    p.add_argument("case", help="case folder")
    p.add_argument("-o", "--output", help="output file (default: CASE/timeline.jsonl or .csv)")
    p.add_argument("--format", choices=["jsonl", "l2tcsv"], default=None,
                   help="jsonl (Timesketch) or l2tcsv (Plaso CSV); default from the file "
                        "extension, else jsonl")
    p.add_argument("--merge", action="append", metavar="FILE",
                   help="Plaso json_line or Timesketch JSONL timeline to merge (repeatable)")
    p.set_defaults(func=cmd_timeline)

    p = sub.add_parser(
        "report", help="write a case report (HTML, or PDF with the [gui] extra)",
        description="Write a self-contained case report: summary, ranked findings, every "
                    "flagged process with its reasons, extracted files and Ghidra results, "
                    "indicators, and the evidence-handling log.")
    p.add_argument("case", help="case folder")
    p.add_argument("-o", "--output",
                   help="report file, .html or .pdf (default: CASE/report.html)")
    p.add_argument("--all", action="store_true", help="also list unflagged processes")
    p.add_argument("--analyst", help="name to show on the report")
    p.add_argument("--config", help="scoring.yaml to score with")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser(
        "delete", help="permanently delete extracted files (raw or quarantined)",
        description="Overwrite and delete extracted files. Their SHA-256 fingerprints, "
                    "sizes and origins stay in quarantine/log.jsonl and their analysis stays "
                    "in the case. Cannot be undone.")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="process whose files to delete")
    p.add_argument("--quarantined", action="store_true",
                   help="delete every quarantined file in the case")
    p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser(
        "extract", help="extract process executables from the image into the case",
        description="Extract the executables of chosen processes (default: critical and "
                    "high) from the memory image into CASE/dumps, so they can be analyzed "
                    "or quarantined.")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="process to extract (repeatable)")
    p.add_argument("--severity", choices=SEVERITY_LEVELS, default=None,
                   help="extract every process at or above this severity (default: high)")
    p.add_argument("--vol", help="Volatility 3 executable or vol.py (default: as analyzed)")
    p.add_argument("--timeout", type=float, default=None, help="timeout in seconds")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser(
        "files", help="analyze extracted files (imports, strings; optionally Ghidra)",
        description="Read the imports and strings of every extracted file (executables "
                    "and injected regions) and re-score. With --ghidra, also run Ghidra: "
                    "functions, which functions call notable APIs, and decompiled C.")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="only this process (repeatable)")
    p.add_argument("--ghidra", action="store_true", help="also run Ghidra (slower)")
    p.add_argument("--yara", action="append", metavar="DIR",
                   help="extra YARA rules folder or file (repeatable)")
    p.add_argument("--ghidra-dir", help="Ghidra install folder (default: auto-detect)")
    p.add_argument("--top", type=int, default=10, help="flagged processes to print")
    p.set_defaults(func=cmd_files)

    p = sub.add_parser(
        "lookup", help="look up extracted files' fingerprints on VirusTotal / MalwareBazaar",
        description="Send the SHA-256 (and, for MalwareBazaar, the import hash) of each "
                    "extracted file to threat-intelligence services and re-score. Only "
                    "fingerprints are sent, never file contents. Needs free API keys: "
                    "VT_API_KEY and/or MALWAREBAZAAR_API_KEY (environment variables are "
                    "safer than --vt-key/--mb-key, which other programs can see).")
    p.add_argument("case", help="case folder")
    p.add_argument("--pid", type=int, action="append", help="only this process (repeatable)")
    p.add_argument("--vt-key", help="VirusTotal API key (default: $VT_API_KEY)")
    p.add_argument("--mb-key", help="MalwareBazaar API key (default: $MALWAREBAZAAR_API_KEY)")
    p.add_argument("--no-vt", action="store_true", help="skip VirusTotal")
    p.add_argument("--no-mb", action="store_true", help="skip MalwareBazaar")
    p.add_argument("--yes", action="store_true", help="don't ask before sending")
    p.add_argument("--top", type=int, default=10, help="flagged processes to print")
    p.set_defaults(func=cmd_lookup)

    p = sub.add_parser(
        "attack", help="list the MITRE ATT&CK techniques the evidence suggests",
        description="List the ATT&CK techniques mapped from flagged processes and system "
                    "findings. With -o, also write an ATT&CK Navigator layer (JSON).")
    p.add_argument("case", help="case folder")
    p.add_argument("-o", "--output", help="write an ATT&CK Navigator layer to this .json")
    p.add_argument("--config", help="scoring.yaml to merge over the defaults")
    p.add_argument("--min-score", type=int, default=1,
                   help="only processes scoring at least this (default 1: all flagged)")
    p.set_defaults(func=cmd_attack)

    p = sub.add_parser(
        "stix", help="export indicators as a STIX 2.1 bundle (MISP, OpenCTI, SIEMs)",
        description="Write the case's indicators (extracted-program hashes, malware file "
                    "names, outside IPs, .onion domains, mutexes, Run keys), the malware "
                    "families and ATT&CK techniques as a STIX 2.1 JSON bundle.")
    p.add_argument("case", help="case folder")
    p.add_argument("-o", "--output", help="output .json (default CASE/indicators.stix.json)")
    p.add_argument("--min-score", type=int, default=40,
                   help="only processes scoring at least this (default 40: high and "
                        "critical)")
    p.add_argument("--tlp", default="amber", choices=["clear", "green", "amber", "red"],
                   help="Traffic Light Protocol marking: who may see it (default amber)")
    p.add_argument("--config", help="scoring.yaml to merge over the defaults")
    p.set_defaults(func=cmd_stix)

    p = sub.add_parser(
        "baseline", help="compare cases with known-clean images (baseline diff)",
        description="A baseline is a fingerprint of known-clean memory images of the same "
                    "kind of machine. Compared with one, a case's new programs, DLLs, "
                    "services, autostart entries and listening ports stand out, and "
                    "signals the clean machines raise too are discounted.")
    bsub = p.add_subparsers(dest="baseline_command", required=True)
    b = bsub.add_parser("create", help="make a baseline from clean case folders")
    b.add_argument("cases", nargs="+", help="case folder(s) of clean images")
    b.add_argument("-o", "--output", required=True, help="baseline file to write (.json)")
    b.set_defaults(func=cmd_baseline_create)
    b = bsub.add_parser("set", help="compare a case with a baseline and re-score")
    b.add_argument("case", help="case folder")
    b.add_argument("baseline", help="baseline .json (or a clean case folder)")
    b.add_argument("--top", type=int, default=10, help="flagged processes to print")
    b.add_argument("--limit", type=int, default=15, help="items to print per section")
    b.set_defaults(func=cmd_baseline_set)
    b = bsub.add_parser("show", help="list what a case has that its baseline doesn't")
    b.add_argument("case", help="case folder")
    b.add_argument("--limit", type=int, default=50, help="items to print per section")
    b.set_defaults(func=cmd_baseline_show)
    b = bsub.add_parser("clear", help="stop comparing a case with a baseline")
    b.add_argument("case", help="case folder")
    b.add_argument("--top", type=int, default=10, help="flagged processes to print")
    b.set_defaults(func=cmd_baseline_clear)

    p = sub.add_parser(
        "iocs", help="check a case against indicator lists (STIX or text)",
        description="Check a case against lists of known-bad indicators: STIX 2.1 bundles "
                    "(another machine's memtriage export, a threat feed) or text files of "
                    "hashes, IPs, domains, mutexes and file names. Matches become scored "
                    "signals. The lists are read locally; nothing is sent anywhere.")
    isub = p.add_subparsers(dest="iocs_command", required=True)
    b = isub.add_parser("add", help="check a case against these lists and re-score")
    b.add_argument("case", help="case folder")
    b.add_argument("lists", nargs="+", help="STIX .json bundles or text files")
    b.add_argument("--top", type=int, default=10, help="flagged processes to print")
    b.add_argument("--limit", type=int, default=20, help="matched indicators to print")
    b.set_defaults(func=cmd_iocs_add)
    b = isub.add_parser("show", help="list the case's indicator matches")
    b.add_argument("case", help="case folder")
    b.add_argument("--limit", type=int, default=100, help="matched indicators to print")
    b.set_defaults(func=cmd_iocs_show)
    b = isub.add_parser("clear", help="stop checking a case against indicator lists")
    b.add_argument("case", help="case folder")
    b.add_argument("--top", type=int, default=10, help="flagged processes to print")
    b.set_defaults(func=cmd_iocs_clear)

    p = sub.add_parser(
        "sweep", help="check many cases against indicator lists (read-only)",
        description="Check every case against indicator lists and report which match, "
                    "without changing the cases. For example: one machine's memtriage STIX "
                    "export against the cases of 40 others.")
    p.add_argument("lists", nargs="+", help="STIX .json bundles or text files")
    p.add_argument("--cases", nargs="+", required=True, help="case folders to check")
    p.add_argument("-o", "--output", help="also write the results as JSON")
    p.add_argument("--limit", type=int, default=10, help="matched indicators per case")
    p.set_defaults(func=cmd_sweep)

    p = sub.add_parser(
        "commands", help="typed console commands and scheduled tasks",
        description="List the commands typed into console windows (cmd.exe and others), "
                    "recovered from memory, and the scheduled tasks, marking the ones "
                    "memtriage flagged.")
    p.add_argument("case", help="case folder")
    p.add_argument("--all", action="store_true", help="list every scheduled task")
    p.set_defaults(func=cmd_commands)

    p = sub.add_parser(
        "compare", help="put two cases side by side (two machines, or one machine twice)",
        description="Compare two analyzed cases: indicators their flagged processes share "
                    "(file hashes, import hashes, outside IPs, mutexes, YARA rules, malware "
                    "families, autostart programs), findings that are new, gone, stronger "
                    "or weaker, and programs, services, autostart entries and listening "
                    "ports in only one of them. Nothing is re-scored.")
    p.add_argument("case_a", help="first case folder (A: e.g. the earlier or first machine)")
    p.add_argument("case_b", help="second case folder (B)")
    p.add_argument("-o", "--output", help="also write the comparison (.html or .json)")
    p.add_argument("--labels", help="names for the two cases, e.g. before,after")
    p.add_argument("--min-score", type=int, default=1,
                   help="indicators come from processes scoring at least this (default 1)")
    p.add_argument("--limit", type=int, default=25, help="items to print per section")
    p.add_argument("--config", help="scoring.yaml to merge over the defaults")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("default-config", help="print the default scoring.yaml to customize")
    p.set_defaults(func=cmd_default_config)

    p = sub.add_parser("plugins", help="list the Volatility plugins memtriage runs")
    p.set_defaults(func=cmd_plugins)

    p = sub.add_parser("gui", help="open the desktop app (same as memtriage-gui)")
    p.add_argument("case", nargs="?", help="case folder to open")
    p.set_defaults(func=cmd_gui)
    return parser


def _safe_console() -> None:
    """Process names, paths and strings come from the memory image and can hold any
    character; a console that can't show one (Windows' cp1252) prints a substitute
    instead of crashing."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(errors="backslashreplace")
            except (ValueError, OSError):
                pass


def main(argv: list[str] | None = None) -> int:
    _safe_console()
    args = build_parser().parse_args(argv)
    return args.func(args)
