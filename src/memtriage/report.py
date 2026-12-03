"""Case report: one self-contained HTML file to hand over after an investigation.

Every value that came out of the memory image (process names, command lines, paths,
strings, decompiled code) is attacker-controlled, so all of it goes through ``e()``, and
the page has a Content-Security-Policy that forbids scripts and remote loads. The markup
sticks to tables and simple CSS so the same HTML also renders through Qt's QTextDocument
for PDF output (:mod:`memtriage.report_pdf`).
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path

from memtriage import __version__
from memtriage.pipeline import LoadedCase
from memtriage.quarantine import deleted_files, is_quarantined, read_log
from memtriage.scoring import severity

SEV_COLORS = {"critical": "#c0392b", "high": "#d35400", "medium": "#b7950b",
              "low": "#2e6da4", "none": "#7f8c8d"}
MAX_DECOMPILED = 2
MAX_C_LINES = 60


def e(value) -> str:
    """Escape anything for HTML. Use for every value from the case."""
    return html.escape("" if value is None else str(value), quote=True)


def _badge(sev: str) -> str:
    color = SEV_COLORS.get(sev, SEV_COLORS["none"])
    label = sev.upper() if sev != "none" else "CLEAN"
    return (f'<span class="badge" style="background-color:{color};color:#ffffff">'
            f"&nbsp;{label}&nbsp;</span>")


def _image_info(case_root: Path) -> dict:
    try:
        rows = json.loads((case_root / "raw" / "info.json").read_text("utf-8"))
        return {r.get("Variable"): r.get("Value") for r in rows}
    except (OSError, ValueError):
        return {}


def _os_line(info: dict) -> str:
    if not info:
        return "unknown"
    major, minor = info.get("NtMajorVersion"), info.get("NtMinorVersion")
    names = {("10", "0"): "Windows 10/11", ("6", "3"): "Windows 8.1",
             ("6", "2"): "Windows 8", ("6", "1"): "Windows 7", ("6", "0"): "Windows Vista",
             ("5", "1"): "Windows XP"}
    name = names.get((str(major), str(minor)), f"Windows NT {major}.{minor}")
    bits = "64-bit" if str(info.get("Is64Bit")).lower() == "true" else "32-bit"
    build = info.get("NTBuildLab") or ""
    return f"{name} {bits}" + (f" (build {build})" if build else "")


def _file_status(case_root: Path, rel: str, gone: set[str]) -> str:
    if rel in gone:
        return "deleted (fingerprint kept)"
    if is_quarantined(case_root, rel):
        return "quarantined"
    if (case_root / rel).is_file():
        return "raw file in case (may be live malware)"
    return "not on disk"


def _reputation(fa) -> str:
    """One short line per lookup service that answered (opt-in fingerprint lookups)."""
    lk = fa.lookups or {}
    out = []
    vt = lk.get("virustotal") or {}
    if vt.get("found"):
        out.append(f"VirusTotal {vt.get('malicious', 0)}/{vt.get('engines', '?')}"
                   + (f" {vt['label']}" if vt.get("label") else ""))
    elif "found" in vt:
        out.append("VirusTotal: unknown")
    mb = lk.get("malwarebazaar") or {}
    if mb.get("found"):
        out.append(f"MalwareBazaar: {mb.get('signature') or 'known sample'}")
    elif "found" in mb:
        out.append("MalwareBazaar: unknown")
    imp = lk.get("malwarebazaar_imphash") or {}
    if imp.get("found"):
        fams = ", ".join(f"{k} ×{v}" for k, v in (imp.get("signatures") or {}).items())
        out.append(f"imphash: {imp.get('samples')} known sample(s)"
                   + (f" ({fams})" if fams else ""))
    return "; ".join(out) or "not looked up"


def _kv_table(rows: list[tuple[str, str]], mono: set[str] = frozenset()) -> str:
    out = ['<table class="kv" cellspacing="0" cellpadding="4">']
    for k, v in rows:
        cls = ' class="mono"' if k in mono else ""
        out.append(f'<tr><th>{e(k)}</th><td{cls}>{v}</td></tr>')
    out.append("</table>")
    return "\n".join(out)


def build_report(loaded: LoadedCase, include_clean: bool = False,
                 analyst: str | None = None, title: str | None = None) -> str:
    case_root = loaded.root
    snap, scores, config = loaded.snapshot, loaded.scores, loaded.config
    manifest = loaded.manifest
    info = _image_info(case_root)
    image = manifest.get("image", {})
    image_name = Path(image.get("path", "")).name or case_root.name
    findings = [f for f in scores.findings if include_clean or f.score > 0]
    flagged = [f for f in scores.findings if f.score > 0]
    counts: dict[str, int] = {}
    for f in scores.findings:
        sev = severity(f.score, config)
        counts[sev] = counts.get(sev, 0) + 1
    plugins = manifest.get("plugins", [])
    failed_plugins = [p for p in plugins if not p.get("ok")]
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    title = title or f"memtriage report: {image_name}"

    parts: list[str] = []
    add = parts.append
    add(f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>
body {{ font-family: "Segoe UI", Arial, sans-serif; font-size: 10pt; color: #1d232b;
        margin: 24px auto; max-width: 1050px; line-height: 1.4; }}
h1 {{ font-size: 20pt; margin: 0 0 4px 0; }}
h2 {{ font-size: 14pt; margin: 24px 0 8px 0; border-bottom: 2px solid #1d232b; }}
h3 {{ font-size: 12pt; margin: 18px 0 6px 0; }}
.muted {{ color: #5d6670; }}
.mono, pre, code {{ font-family: Consolas, "Cascadia Mono", monospace; font-size: 9pt; }}
table {{ border-collapse: collapse; width: 100%; margin: 4px 0 10px 0; }}
th {{ text-align: left; background-color: #eef1f4; padding: 4px 6px;
      border-bottom: 1px solid #c9cfd6; font-weight: 600; }}
td {{ padding: 4px 6px; border-bottom: 1px solid #e3e7eb; vertical-align: top; }}
table.kv th {{ width: 160px; background-color: #f6f7f9; }}
.badge {{ font-weight: 700; font-size: 8.5pt; }}
.num {{ text-align: right; }}
.wrap {{ word-break: break-all; }}
pre {{ background-color: #f6f7f9; border: 1px solid #e3e7eb; padding: 8px;
       white-space: pre-wrap; word-break: break-all; }}
.process {{ page-break-before: always; }}
.summary {{ font-size: 11pt; }}
.note {{ background-color: #fff8e1; border-left: 4px solid #b7950b; padding: 6px 10px; }}
@media print {{ body {{ margin: 0; max-width: none; }} a {{ color: #1d232b; }} }}
</style></head><body>
<h1>{e(title)}</h1>
<p class="muted">Generated {e(now)} by memtriage {e(__version__)}
{(" &middot; Analyst: " + e(analyst)) if analyst else ""}</p>
""")

    # --- summary ---------------------------------------------------------------------
    sev_text = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low")
                         if counts.get(s))
    add('<h2>Summary</h2><p class="summary">')
    if flagged:
        add(f"<b>{len(flagged)} of {len(scores.findings)} processes</b> were flagged as "
            f"suspicious ({e(sev_text)}). The highest-scoring is "
            f"<b>{e(flagged[0].process.name)}</b> (PID {flagged[0].process.pid}, score "
            f"{flagged[0].score}).")
    else:
        add(f"None of the {len(scores.findings)} processes were flagged.")
    add("</p>")
    if scores.skipped_rules:
        lines = "; ".join(f"{e(rule)} (needs {e(', '.join(m))})"
                          for rule, m in scores.skipped_rules.items())
        add(f'<p class="note"><b>Not checked:</b> {lines}. A clean result for these rules '
            f"means nothing, because the data they need was not available.</p>")

    config_name = "default scoring" if not manifest.get("scoring_config") else \
        manifest["scoring_config"]
    add(_kv_table([
        ("Memory image", e(image.get("path", "?"))),
        ("Image size", e(f"{image.get('size_bytes', 0):,} bytes")),
        ("Operating system", e(_os_line(info))),
        ("Image time", e(info.get("SystemTime", "unknown"))),
        ("Case folder", e(case_root)),
        ("Analyzed", e(manifest.get("created", "?"))),
        ("Plugins", e(f"{len(plugins) - len(failed_plugins)} of {len(plugins)} succeeded")
         + ("" if not failed_plugins else
            " &middot; failed: " + e(", ".join(p["name"] for p in failed_plugins)))),
        ("Scoring", e(config_name)),
    ], mono={"Memory image", "Case folder"}))

    # --- ranked findings ----------------------------------------------------------------
    add("<h2>Ranked findings</h2>")
    if not findings:
        add('<p class="muted">No flagged processes.</p>')
    else:
        add('<table cellspacing="0" cellpadding="4"><tr><th class="num">Score</th>'
            "<th>Severity</th><th>Process</th><th class='num'>PID</th><th class='num'>PPID</th>"
            "<th>Top reason</th></tr>")
        for f in findings:
            sev = severity(f.score, config)
            top = ""
            if f.signals:  # short here; every reason in full is in the process's section
                reason = f.signals[0].reason
                top = e(reason if len(reason) <= 110 else reason[:107] + "…")
                if len(f.signals) > 1:
                    top += f" <span class='muted'>(+{len(f.signals) - 1} more)</span>"
            add(f"<tr><td class='num'><b>{f.score}</b></td><td>{_badge(sev)}</td>"
                f"<td>{e(f.process.name)}</td><td class='num'>{f.process.pid}</td>"
                f"<td class='num'>{e(f.process.ppid)}</td><td>{top}</td></tr>")
        add("</table>")

    # --- system findings ------------------------------------------------------------------
    if scores.system:
        add("<h2>System findings</h2><p class='muted'>Persistence that doesn't belong to one "
            "running process (the program may not be running at capture time), and "
            "suspicious commands typed into console windows.</p>"
            "<table cellspacing='0' cellpadding='4'><tr><th>Severity</th><th>Finding</th>"
            "<th>Where</th></tr>")
        for sf in scores.system:
            where = (sf.evidence.get("key") or sf.evidence.get("service")
                     or (f"task {sf.evidence['task']}" if sf.evidence.get("task") else "")
                     or (f"console PID {sf.evidence['host_pid']}"
                         if sf.evidence.get("host_pid") is not None else ""))
            if sf.evidence.get("last_write"):
                where += f" (last written {sf.evidence['last_write']})"
            add(f"<tr><td>{_badge(severity(sf.weight, config))}</td><td>{e(sf.reason)}</td>"
                f"<td class='mono wrap'>{e(where)}</td></tr>")
        add("</table>")

    # --- indicator lists ------------------------------------------------------------------
    if snap.iocs is not None:
        matched: dict[str, list] = {}
        for h in snap.ioc_hits:
            matched.setdefault(h.indicator.id, []).append(h)
        add(f"<h2>Known indicators</h2><p>Checked against {e(snap.iocs.summary())}: "
            f"<b>{len(matched)} matched</b>.</p>")
        if matched:
            add("<table cellspacing='0' cellpadding='4'><tr><th>Indicator</th><th>List</th>"
                "<th>Found</th></tr>")
            for group in matched.values():
                ind = group[0].indicator
                found = "<br>".join(e(h.what) for h in group[:10])
                add(f"<tr><td class='wrap'>{e(ind.name)}</td>"
                    f"<td>{e(Path(ind.source).name)}</td><td class='wrap'>{found}</td></tr>")
            add("</table>")

    # --- typed commands and scheduled tasks -----------------------------------------------
    flagged_cmds = {(sf.evidence.get("host_pid"), sf.evidence.get("slot")):
                    ", ".join(sf.evidence.get("matched") or [])
                    for sf in scores.system if sf.id == "console_command"}
    if snap.commands:
        add(f"<h2>Typed commands ({len(snap.commands)})</h2><p class='muted'>Commands typed "
            "into console windows, recovered from the console host's history.</p>"
            "<table cellspacing='0' cellpadding='4'><tr><th>Console PID</th><th>Program</th>"
            "<th>Command</th><th>Concern</th></tr>")
        for c in snap.commands[:200]:
            why = flagged_cmds.get((c.pid, c.slot), "")
            add(f"<tr><td class='num'>{c.pid}</td><td>{e(c.application)}</td>"
                f"<td class='mono wrap'>{e(c.command)}</td><td>{e(why)}</td></tr>")
        add("</table>")
    elif snap.plugin_ok.get("cmdhistory"):
        add("<h2>Typed commands</h2><p>No command history was found in memory.</p>")
    if snap.tasks:
        noted = {sf.evidence.get("task"): sf for sf in scores.system
                 if sf.id in ("suspicious_task", "baseline_new_task")}
        listed = [t for t in snap.tasks if t.name in noted]
        add(f"<h2>Scheduled tasks</h2><p>{len(snap.tasks)} scheduled tasks were found"
            + (f"; {len(listed)} flagged or new since the baseline:" if listed else
               "; none was flagged.") + "</p>")
        if not any(t.action for t in snap.tasks):
            add("<p class='muted'>This Windows version keeps each task's program in a file, "
                "not the registry, so the programs are unknown.</p>")
        if listed:
            add("<table cellspacing='0' cellpadding='4'><tr><th>Task</th><th>Trigger</th>"
                "<th>Runs</th><th>Created</th><th>Finding</th></tr>")
            for t in listed:
                add(f"<tr><td>{e(t.name)}</td><td>{e(t.trigger)}</td>"
                    f"<td class='mono wrap'>{e(t.command)}</td><td>{e(t.created)}</td>"
                    f"<td>{e(noted[t.name].reason)}</td></tr>")
            add("</table>")

    # --- baseline ---------------------------------------------------------------------------
    bdiff = snap.baseline_diff
    if bdiff is not None:
        add("<h2>Compared with baseline</h2>")
        add(f"<p>{e(manifest.get('baseline', {}).get('path', ''))}: "
            f"{e(snap.baseline.summary())}.</p>")
        if bdiff.os_mismatch:
            add(f'<p class="note"><b>Warning:</b> {e(bdiff.os_mismatch)}</p>')
        rows = [("New programs", [f"{n} (PID {pid}): {p}" for pid, n, p
                                  in bdiff.new_processes]),
                ("New parent/child pairs", [f"{n} (PID {pid}) started by {par}"
                                            for pid, n, par in bdiff.new_parents]),
                ("New DLLs in familiar programs", [
                    f"{snap.processes[pid].name} (PID {pid}): {dll}"
                    for pid, dlls in bdiff.new_modules.items() for dll in dlls]),
                ("New or changed services", [f"{n}: {p}" + (" (program changed)" if c
                                                              else "")
                                             for n, p, c in bdiff.new_services]),
                ("New autostart entries", [f"{a.name}: {a.data}"
                                           for a in bdiff.new_autostarts]),
                ("New listening ports", [f"{o} (PID {pid}): {pr} {po}"
                                         for pid, o, pr, po in bdiff.new_listeners]),
                ("New scheduled tasks", [f"{t.name}: {t.command or t.trigger or ''}"
                                         for t in bdiff.new_tasks])]
        add("<table cellspacing='0' cellpadding='4'><tr><th>What's new</th>"
            "<th class='num'>Count</th><th>Items</th></tr>")
        for title, items in rows:
            shown = "<br>".join(e(i) for i in items[:25])
            if len(items) > 25:
                shown += f"<br><span class='muted'>... {len(items) - 25} more</span>"
            add(f"<tr><td>{e(title)}</td><td class='num'>{len(items)}</td>"
                f"<td class='mono wrap'>{shown or '—'}</td></tr>")
        add("</table>")

    # --- ATT&CK ----------------------------------------------------------------------------
    from memtriage import attack
    techniques = attack.observed(scores)
    if techniques:
        add("<h2>MITRE ATT&amp;CK techniques</h2><p class='muted'>Techniques the evidence "
            "suggests (from flagged processes and system findings). A mapping says what "
            "the evidence is consistent with, not that the technique was proven.</p>"
            "<table cellspacing='0' cellpadding='4'><tr><th>Tactic</th><th>Technique</th>"
            "<th>Name</th><th>Processes</th><th class='num'>Top score</th></tr>")
        for o in techniques:
            tac = ", ".join(t.replace("-", " ") for t in o.tactics)
            procs = ", ".join(f"{snap.processes[p].name} ({p})" if p in snap.processes
                              else str(p) for p in o.pids) or "system"
            add(f"<tr><td>{e(tac)}</td><td class='mono'>{e(o.technique)}</td>"
                f"<td>{e(o.name)}</td><td>{e(procs)}</td>"
                f"<td class='num'>{o.score}</td></tr>")
        add("</table>")

    # --- per process ----------------------------------------------------------------------
    gone_all = {d["original"] for d in deleted_files(case_root)}
    iocs: dict[str, set] = {"YARA rules matched": set(),
                            "SHA-256 (extracted files)": set(), "Bitcoin addresses": set(),
                            ".onion addresses": set(), "Outside IP addresses": set(),
                            "Program paths": set()}
    for sf in scores.system:
        if sf.evidence.get("program"):
            iocs["Program paths"].add(sf.evidence["program"])
        elif sf.evidence.get("binary"):
            iocs["Program paths"].add(sf.evidence["binary"])
    for f in flagged:
        p = f.process
        sev = severity(f.score, config)
        add(f'<div class="process"><h2>{e(p.name)} &middot; PID {p.pid} &middot; '
            f"score {f.score} {_badge(sev)}</h2>")
        chain, seen, cur = [], {p.pid}, p
        while cur.ppid in snap.processes and cur.ppid not in seen:
            cur = snap.processes[cur.ppid]
            seen.add(cur.pid)
            chain.append(f"{cur.name} ({cur.pid})")
        path = p.audit_path or p.path
        if path:
            iocs["Program paths"].add(path)
        add(_kv_table([
            ("Parent chain", e(" › ".join(reversed(chain)) or "—")),
            ("Command line", e(p.cmdline or "—")),
            ("Path (PEB)", e(p.path or "—")),
            ("Path (kernel)", e(p.audit_path or "—")),
            ("Created", e(p.create_time or "—")),
            ("Exited", e(p.exit_time or "still running")),
            ("Seen by", e(", ".join(sorted(p.sources)))),
        ], mono={"Command line", "Path (PEB)", "Path (kernel)"}))

        add("<h3>Why it scored "
            f"{f.score}</h3><table cellspacing='0' cellpadding='4'><tr><th class='num'>"
            "Weight</th><th>Reason</th><th>Rule</th></tr>")
        for s in f.signals:
            w = f"+{s.weight}"
            if s.evidence.get("multiplier"):
                w += f" ({s.evidence['base_weight']}×{s.evidence['multiplier']:g})"
            tech = (f"<br><span class='muted'>{e(', '.join(s.attack))}</span>"
                    if s.attack else "")
            add(f"<tr><td class='num'><b>{e(w)}</b></td><td>{e(s.reason)}</td>"
                f"<td class='mono'>{e(s.id)}{tech}</td></tr>")
            if s.id == "yara_match":
                fam = (s.evidence.get("meta") or {}).get("family")
                iocs["YARA rules matched"].add(s.evidence["rule"] + (f" ({fam})" if fam else ""))
            if s.id == "file_iocs":
                label = s.evidence.get("indicator", "")
                key = ("Bitcoin addresses" if "Bitcoin" in label else
                       ".onion addresses" if "onion" in label else None)
                if key:
                    iocs[key].update(s.evidence.get("matches", []))
        add("</table>")

        files = snap.files_for(p.pid)
        gone = {d["original"] for d in deleted_files(case_root, p.pid)}
        if files:
            add("<h3>Extracted files</h3><table cellspacing='0' cellpadding='4'><tr>"
                "<th>File</th><th>Kind</th><th class='num'>Size</th><th>SHA-256</th>"
                "<th>Reputation</th><th>Status</th></tr>")
            for fa in files:
                iocs["SHA-256 (extracted files)"].add(fa.sha256)
                add(f"<tr><td class='mono wrap'>{e(fa.file.rsplit('/', 1)[-1])}</td>"
                    f"<td>{e(fa.kind)}</td><td class='num'>{fa.size:,}</td>"
                    f"<td class='mono wrap'>{e(fa.sha256)}"
                    + (f"<br>imphash {e(fa.imphash)}" if fa.imphash else "") + "</td>"
                    f"<td>{e(_reputation(fa))}</td>"
                    f"<td>{e(_file_status(case_root, fa.file, gone))}</td></tr>")
            add("</table>")

        conns = snap.connections_for(p.pid)
        if conns:
            add("<h3>Network</h3><table cellspacing='0' cellpadding='4'><tr><th>Proto</th>"
                "<th>Local</th><th>Remote</th><th>State</th></tr>")
            for c in conns:
                if c.is_external:
                    iocs["Outside IP addresses"].add(f"{c.foreign_addr}:{c.foreign_port}")
                add(f"<tr><td>{e(c.proto)}</td><td class='mono'>{e(c.local_addr)}:"
                    f"{e(c.local_port)}</td><td class='mono'>{e(c.foreign_addr)}:"
                    f"{e(c.foreign_port)}</td><td>{e(c.state or '')}</td></tr>")
            add("</table>")

        for fa in files:
            g = fa.ghidra or {}
            if not g.get("ok"):
                continue
            add(f"<h3>Ghidra: {e(fa.file.rsplit('/', 1)[-1])}</h3>"
                f"<p class='muted'>Ghidra {e(g.get('ghidra_version', ''))}: "
                f"{g.get('functions', 0):,} functions.</p>")
            callers = g.get("api_callers") or {}
            if callers:
                add("<table cellspacing='0' cellpadding='4'><tr><th>Notable API</th>"
                    "<th>Called from</th></tr>")
                for api, fns in sorted(callers.items()):
                    names = ", ".join(c["function"] for c in fns[:8])
                    add(f"<tr><td class='mono'>{e(api)}</td><td class='mono'>{e(names)}</td>"
                        "</tr>")
                add("</table>")
            for d in (g.get("decompiled") or [])[:MAX_DECOMPILED]:
                lines = d["c"].splitlines()
                more = len(lines) - MAX_C_LINES
                code = "\n".join(lines[:MAX_C_LINES]) + (
                    f"\n/* ... {more} more lines in the case */" if more > 0 else "")
                add(f"<p><b class='mono'>{e(d['function'])}</b> "
                    f"<span class='muted'>@ {e(d['address'])}</span></p><pre>{e(code)}</pre>")
        add("</div>")

    # --- indicators ----------------------------------------------------------------------
    add('<div class="process"><h2>Indicators</h2>')
    if any(iocs.values()):
        add("<p class='muted'>Values to search for elsewhere (other machines, logs, threat "
            "intelligence). Taken from the flagged processes above.</p>")
        for label, values in iocs.items():
            if values:
                add(f"<h3>{e(label)}</h3><pre>{e(chr(10).join(sorted(values)))}</pre>")
    else:
        add('<p class="muted">No indicators were found.</p>')

    # --- chain of custody ------------------------------------------------------------------
    log = read_log(case_root)
    add("<h2>Evidence handling</h2>")
    if log:
        add("<p class='muted'>Every quarantine, restore and delete of extracted files, from "
            "quarantine/log.jsonl.</p><table cellspacing='0' cellpadding='4'><tr><th>Time</th>"
            "<th>Action</th><th class='num'>PID</th><th>File</th><th>SHA-256</th></tr>")
        for entry in log:
            add(f"<tr><td class='mono'>{e(entry.get('time'))}</td><td>{e(entry.get('action'))}"
                f"</td><td class='num'>{e(entry.get('pid'))}</td><td class='mono wrap'>"
                f"{e(str(entry.get('original', '')).rsplit('/', 1)[-1])}</td>"
                f"<td class='mono wrap'>{e(entry.get('sha256'))}</td></tr>")
        add("</table>")
    else:
        add("<p class='muted'>No extracted files were quarantined, restored or deleted.</p>")
    if gone_all:
        add(f"<p class='muted'>{len(gone_all)} extracted file(s) were deleted; their "
            "fingerprints are listed above.</p>")
    add("<p class='muted'>memtriage reads and reports. It never modifies the memory image "
        "or the computer it came from; quarantine and delete act only on files it extracted "
        "into the case folder.</p></div>")
    add("</body></html>")
    return "\n".join(parts)


def write_report(loaded: LoadedCase, out: Path, **kwargs) -> Path:
    out = Path(out)
    out.write_text(build_report(loaded, **kwargs), encoding="utf-8")
    return out
