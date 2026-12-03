"""Explainable suspicion scoring.

Each rule looks at one process (plus the rest of the ``Snapshot`` for context) and yields
``Signal`` objects: a weight and a plain-English reason. Weights and rule settings come
from ``scoring.yaml`` (bundled defaults, optionally merged with a user file). A process's
score is the sum of its signal weights, capped at 100.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from pathlib import Path

import yaml

from memtriage.attack import techniques_for
from memtriage.models import Process, ProcessFinding, Signal, Snapshot

# EPROCESS.ImageFileName holds only the first 14 characters of a process name, so
# "RuntimeBroker.exe" appears in memory as "RuntimeBroker.". Names are compared on that.
NAME_LEN = 14


def name_key(name: str | None) -> str:
    return (name or "").strip().lower()[:NAME_LEN]


def name_set(names) -> set[str]:
    return {name_key(n) for n in names or ()}


# --- configuration ---------------------------------------------------------------------

def default_config_text() -> str:
    return resources.files("memtriage").joinpath("data/scoring.yaml").read_text("utf-8")


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value  # scalars and lists replace
    return out


# Entries under "rules:" that configure something other than a per-process rule.
CONFIG_SECTIONS = {"system_persistence", "console_history"}


def load_config(path: Path | None = None) -> dict:
    """Bundled defaults, with ``path`` (if given) merged over them."""
    config = yaml.safe_load(default_config_text())
    if path is not None:
        user = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(user, dict):
            raise ValueError(f"{path}: expected a YAML mapping at the top level")
        named = set(user.get("rules") or {}) - CONFIG_SECTIONS
        named |= set((user.get("sensitive_processes") or {}).get("rules") or ())
        unknown = named - set(RULES)
        if unknown:
            raise ValueError(f"{path}: unknown rule(s): {', '.join(sorted(unknown))}. "
                             f"Known rules: {', '.join(sorted(RULES))}")
        config = _merge(config, user)
    return config


def severity(score: int, config: dict) -> str:
    bands = config.get("severity", {})
    for label in ("critical", "high", "medium", "low"):
        if label in bands and score >= int(bands[label]):
            return label
    return "none"


# --- rule registry ---------------------------------------------------------------------

RuleFn = Callable[[Process, Snapshot, dict], Iterator[tuple[str, dict]]]


@dataclass(frozen=True)
class Rule:
    id: str
    fn: RuleFn
    requires: tuple[str, ...]  # plugin keys this rule needs to have run successfully


RULES: dict[str, Rule] = {}


def rule(rule_id: str, requires: tuple[str, ...] = ()):
    """Register a rule. The function yields ``(reason, evidence)`` pairs; the engine
    attaches the configured weight."""
    def register(fn: RuleFn) -> RuleFn:
        RULES[rule_id] = Rule(rule_id, fn, requires)
        return fn
    return register


def _hex(n: int | None) -> str:
    return f"{n:#x}" if n is not None else "?"


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


# --- injection and tampering -----------------------------------------------------------

@rule("injected_pe", requires=("malfind",))
def _injected_pe(proc, snap, cfg):
    hits = [r for r in snap.regions_for(proc.pid) if r.has_pe_header]
    if hits:
        where = ", ".join(_hex(r.start) for r in hits[:5])
        yield ((f"PE (MZ) header in private executable memory at {where}"
               f"{' and more' if len(hits) > 5 else ''} ({len(hits)} region"
               f"{'s' if len(hits) != 1 else ''}, not backed by a file)"),
               {"regions": [{"start": r.start, "end": r.end, "protection": r.protection,
                             "dump_file": r.dump_file} for r in hits]})


_ZERO_START = " ".join(["00"] * 16)


def benign_region_reason(region, cfg) -> str | None:
    """Why a malfind hit is known not to be injected code, or None if it might be."""
    hexdump = (region.hexdump or "").lower()
    if cfg.get("skip_empty_start", True) and hexdump.startswith(_ZERO_START):
        return "starts with empty memory (no code at its entry point)"
    for label, pattern in (cfg.get("benign_patterns") or {}).items():
        if re.match(pattern, hexdump):
            return label
    return None


DOTNET_RUNTIMES = ("clr.dll", "mscorwks.dll", "coreclr.dll")


def is_dotnet(proc, snap) -> bool:
    """Does the process run .NET code (its runtime DLL is mapped)?"""
    return any((m.mapped_path or "").lower().endswith(DOTNET_RUNTIMES)
               for m in snap.modules_for(proc.pid))


@rule("injected_code", requires=("malfind",))
def _injected_code(proc, snap, cfg):
    if name_key(proc.name) in name_set(cfg.get("jit_processes")):
        return
    # .NET compiles code at run time (JIT) into exactly this kind of memory.
    if cfg.get("dotnet_is_jit", True) and is_dotnet(proc, snap):
        return
    hits, ignored = [], []
    for r in snap.regions_for(proc.pid):
        if r.has_pe_header:
            continue
        why = benign_region_reason(r, cfg)
        if why:
            ignored.append({"start": r.start, "why": why})
        else:
            hits.append(r)
    if hits:
        r = hits[0]
        yield ((f"{len(hits)} private {r.protection or 'executable'} region"
               f"{'s' if len(hits) != 1 else ''} with no file behind "
               f"{'them' if len(hits) != 1 else 'it'} (first at {_hex(r.start)}, "
               f"starts {(r.hexdump or '?')[:23]})"),
               {"regions": [{"start": h.start, "end": h.end, "protection": h.protection,
                             "notes": h.notes, "dump_file": h.dump_file} for h in hits],
                "ignored": ignored})


@rule("hollowed_process", requires=("hollowprocesses",))
def _hollowed(proc, snap, cfg):
    notes = snap.hollowing_for(proc.pid)
    if notes:
        yield (notes[0].note + (f" (+{len(notes) - 1} more)" if len(notes) > 1 else ""),
               {"notes": [n.note for n in notes]})


@rule("peb_masquerade", requires=("pebmasquerade",))
def _masquerade(proc, snap, cfg):
    """Fires only when the PEB's path really names a different file than the kernel's
    record. Volatility's own *_Spoofed flags compare string-length fields, which are
    legitimately odd for early processes like smss.exe, so they are kept as evidence
    but never fire on their own."""
    for m in snap.masquerades:
        if m.pid != proc.pid or not m.peb_path:
            continue
        peb = normalize_path(m.peb_path)
        kernel = normalize_path(m.audit_name) if m.audit_name and "\\" in m.audit_name else None
        peb_name = peb.rsplit("\\", 1)[-1]
        mismatch = []
        if kernel and kernel != peb:
            mismatch.append(f"kernel says '{m.audit_name}'")
        elif m.eprocess_name and name_key(m.eprocess_name) != name_key(peb_name):
            mismatch.append(f"kernel name is '{m.eprocess_name}'")
        if mismatch:
            yield (f"PEB claims the image is '{m.peb_path}' but {mismatch[0]}",
                   {"eprocess_name": m.eprocess_name, "audit_name": m.audit_name,
                    "peb_path": m.peb_path, "volatility_path_flag": m.path_spoofed,
                    "volatility_cmdline_flag": m.cmdline_spoofed})


@rule("process_ghosting", requires=("processghosting",))
def _ghosting(proc, snap, cfg):
    for g in snap.ghosting:
        if g.pid != proc.pid:
            continue
        why = []
        if g.delete_pending:
            why.append("its file is pending deletion")
        if g.delete_on_close:
            why.append("its image is marked delete-on-close")
        if g.file_object == 0:
            why.append("it has no backing file object")
        if why:
            yield ((f"Process image has no stable file on disk: {', '.join(why)}"
                   f"{f' ({g.path})' if g.path else ''}"),
                   {"path": g.path, "base": g.base})


def hidden_module_kind(m, cfg) -> str | None:
    """Classify an ldrmodules row: "partial" (in some loader lists but removed from
    others: deliberate unlinking), "outside" (code file from outside the trusted folders
    and in no list), or None (normal)."""
    if not m.unlinked or not m.mapped_path:
        return None  # no file behind the mapping: process_ghosting covers that
    path = normalize_path(m.mapped_path)
    if not path.endswith(tuple(e.lower() for e in cfg.get("code_extensions") or ())):
        return None  # fonts, .mui language files, type libraries: mapped as data
    if m.in_load or m.in_init or m.in_mem:
        return "partial"
    # In no list at all is also how Windows maps a DLL loaded as data or resources
    # (LoadLibraryEx with LOAD_LIBRARY_AS_DATAFILE), which system files often are.
    if path.startswith(tuple(d.lower() for d in cfg.get("trusted_dirs") or ())):
        return None
    return "outside"


@rule("unlinked_module", requires=("ldrmodules",))
def _unlinked(proc, snap, cfg):
    mods = snap.modules_for(proc.pid)
    if not any(m.in_load or m.in_init or m.in_mem for m in mods):
        return  # no loader lists at all (e.g. System): nothing was unlinked
    found = [(m, kind) for m in mods if (kind := hidden_module_kind(m, cfg))]
    # .NET maps its assemblies itself, so they are in none of Windows' loader lists.
    # Only deliberate unlinking ("partial") still counts in a .NET process.
    if found and cfg.get("dotnet_assemblies_ok", True) and is_dotnet(proc, snap):
        found = [(m, k) for m, k in found if k == "partial"]
    if not found:
        return
    names = ", ".join(m.mapped_path.rsplit("\\", 1)[-1] for m, _ in found[:3])
    partial = sum(1 for _, k in found if k == "partial")
    how = []
    if partial:
        how.append(f"{partial} removed from some loader lists but not others")
    if len(found) - partial:
        how.append(f"{len(found) - partial} from outside Windows folders and in no list")
    yield ((f"{len(found)} DLL{'s' if len(found) != 1 else ''} hidden from the loader "
           f"({'; '.join(how)}): {names}{' ...' if len(found) > 3 else ''}"),
           {"modules": [{"base": m.base, "path": m.mapped_path, "in_load": m.in_load,
                         "in_init": m.in_init, "in_mem": m.in_mem, "kind": k}
                        for m, k in found]})


@rule("hidden_process", requires=("pslist", "psscan"))
def _hidden(proc, snap, cfg):
    if proc.sources == {"psscan"} and not proc.exited:
        if not readable_name(proc.name):
            return  # a damaged leftover structure the scan carved, not a real process
        yield (("Found by memory scan (psscan) but missing from the active process list, "
               "and it has not exited"), {"sources": sorted(proc.sources)})


def readable_name(name: str | None) -> bool:
    """Real process names are printable text; memory-scan hits on damaged structures
    often aren't."""
    return bool(name) and all(ch.isprintable() and ch != "\ufffd" for ch in name)


# --- identity --------------------------------------------------------------------------

@rule("wrong_parent", requires=("pslist",))
def _wrong_parent(proc, snap, cfg):
    expected = {name_key(k): name_set(v) for k, v in (cfg.get("expected_parents") or {}).items()}
    allowed = expected.get(name_key(proc.name))
    parent = snap.processes.get(proc.ppid) if proc.ppid is not None else None
    if not allowed or parent is None or parent.pid == proc.pid:
        return
    p_time, c_time = _time(parent.create_time), _time(proc.create_time)
    if p_time and c_time and p_time > c_time:
        return  # parent PID was reused by a newer process; can't judge
    if name_key(parent.name) not in allowed:
        yield ((f"{proc.name} was started by {parent.name} (PID {parent.pid}); "
               f"expected {' or '.join(sorted(expected[name_key(proc.name)]))}"),
               {"parent_pid": parent.pid, "parent_name": parent.name})


@rule("duplicate_singleton", requires=("pslist",))
def _duplicate(proc, snap, cfg):
    key = name_key(proc.name)
    if key not in name_set(cfg.get("processes")) or proc.exited:
        return
    twins = [p.pid for p in snap.processes.values()
             if name_key(p.name) == key and not p.exited and p.pid != proc.pid]
    if twins:
        yield ((f"{len(twins) + 1} live copies of {proc.name}, which Windows runs only once "
               f"(other PID{'s' if len(twins) > 1 else ''}: {', '.join(map(str, twins))})"),
               {"other_pids": twins})


_DEVICE = re.compile(r"^\\device\\harddiskvolume\d+")


def normalize_path(path: str) -> str:
    """Lower-case a Windows path and strip drive / device / SystemRoot prefixes, giving
    e.g. ``\\windows\\system32\\svchost.exe``."""
    p = path.strip().strip('"').lower().replace("/", "\\")
    p = _DEVICE.sub("", p)
    for prefix in ("\\??\\", "\\\\?\\"):
        p = p.removeprefix(prefix)
    if len(p) > 1 and p[1] == ":":
        p = p[2:]
    if p.startswith("\\systemroot\\"):
        p = "\\windows\\" + p[len("\\systemroot\\"):]
    return p


@rule("wrong_path", requires=("pstree",))
def _wrong_path(proc, snap, cfg):
    dirs = {name_key(k): v for k, v in (cfg.get("expected_dirs") or {}).items()}
    key = name_key(proc.name)
    if key not in dirs:
        return
    # Prefer the kernel's audit path: the PEB path can be spoofed by the process itself.
    raw = proc.audit_path or proc.path
    if not raw:
        return
    folder = normalize_path(raw).rsplit("\\", 1)[0]
    sub = (dirs[key] or "").strip("\\").lower()
    allowed = {"\\windows" + (f"\\{sub}" if sub else "")}
    if sub == "system32":
        allowed.add("\\windows\\syswow64")
    if folder not in allowed:
        yield (f"{proc.name} is running from {raw}, not from C:{min(allowed)}",
               {"path": raw, "expected": sorted(allowed)})


def _distance(a: str, b: str, limit: int) -> int:
    """Damerau-Levenshtein (optimal string alignment) distance, stopping early past
    ``limit``. Counts a swap of two adjacent letters (scvhost) as one edit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


@rule("name_lookalike")
def _lookalike(proc, snap, cfg):
    key = name_key(proc.name)
    limit = int(cfg.get("max_distance", 2))
    protected = name_set(cfg.get("protected_names"))
    if len(key) < 6 or key in protected or key in name_set(cfg.get("known_legitimate")):
        return
    for target in sorted(protected):
        stem = target.removesuffix(".exe")
        allowed = min(limit, 1) if len(stem) <= 5 else limit
        d = _distance(key, target, allowed)
        if 0 < d <= allowed:
            yield ((f"Name '{proc.name}' is {d} edit{'s' if d != 1 else ''} away from the "
                   f"Windows process '{target}'"), {"lookalike_of": target, "distance": d})
            return


# --- behavior --------------------------------------------------------------------------

@rule("suspicious_cmdline")
def _cmdline(proc, snap, cfg):
    if not proc.cmdline:
        return
    matched = [label for label, pattern in (cfg.get("patterns") or {}).items()
               if re.search(pattern, " " + proc.cmdline, re.IGNORECASE)]
    if matched:
        shown = proc.cmdline if len(proc.cmdline) <= 120 else proc.cmdline[:117] + "..."
        yield (f"Command line shows {', '.join(matched)}: {shown}",
               {"matched": matched, "cmdline": proc.cmdline})


@rule("office_spawned_shell", requires=("pslist",))
def _office_shell(proc, snap, cfg):
    if name_key(proc.name) not in name_set(cfg.get("children")):
        return
    parent = snap.processes.get(proc.ppid) if proc.ppid is not None else None
    if parent and name_key(parent.name) in name_set(cfg.get("parents")):
        p_time, c_time = _time(parent.create_time), _time(proc.create_time)
        if p_time and c_time and p_time > c_time:
            return
        yield (f"{proc.name} was started by {parent.name} (PID {parent.pid})",
               {"parent_pid": parent.pid, "parent_name": parent.name})


@rule("unexpected_network", requires=("netscan",))
def _network(proc, snap, cfg):
    if name_key(proc.name) in name_set(cfg.get("expected")):
        return
    ext = [c for c in snap.connections_for(proc.pid) if c.is_external]
    if ext:
        ends = sorted({f"{c.foreign_addr}:{c.foreign_port}" for c in ext})
        yield ((f"Connection{'s' if len(ends) != 1 else ''} to outside address"
               f"{'es' if len(ends) != 1 else ''} {', '.join(ends[:4])}"
               f"{' ...' if len(ends) > 4 else ''}"),
               {"connections": [{"proto": c.proto, "local": f"{c.local_addr}:{c.local_port}",
                                 "remote": f"{c.foreign_addr}:{c.foreign_port}",
                                 "state": c.state} for c in ext]})


# --- where and what the program is ----------------------------------------------------

def _image_path(proc) -> str | None:
    return proc.audit_path or proc.path


@rule("user_writable_path", requires=("pstree",))
def _user_writable(proc, snap, cfg):
    raw = _image_path(proc)
    if not raw:
        return
    if name_key(raw.rsplit("\\", 1)[-1]) in name_set(cfg.get("allowed_names")):
        return
    path = normalize_path(raw)
    for folder in cfg.get("folders") or ():
        if folder.lower() in path:
            yield ((f"Runs from a user-writable folder, where Windows and installed programs "
                   f"don't normally live: {raw}"), {"path": raw, "matched": folder})
            return


@rule("double_extension", requires=("pstree",))
def _double_extension(proc, snap, cfg):
    raw = _image_path(proc)
    if not raw:
        return
    file_name = raw.replace("/", "\\").rsplit("\\", 1)[-1]
    pattern = cfg.get("pattern")
    if pattern and re.search(pattern, file_name, re.IGNORECASE):
        yield (f"Program file name hides its type behind a second extension: {file_name}",
               {"file_name": file_name, "path": raw})


@rule("suspicious_port", requires=("netscan",))
def _suspicious_port(proc, snap, cfg):
    ports = {int(k): v for k, v in (cfg.get("ports") or {}).items()}
    hits = []
    for c in snap.connections_for(proc.pid):
        if c.local_port in ports and (c.state or "").upper() == "LISTENING":
            hits.append((f"listening on {c.local_addr}:{c.local_port}", ports[c.local_port], c))
        elif c.foreign_port in ports and c.is_external:
            hits.append((f"connected to {c.foreign_addr}:{c.foreign_port}",
                         ports[c.foreign_port], c))
    if hits:
        what = "; ".join(f"{where} ({label})" for where, label, _ in hits[:3])
        yield (f"Uses a port associated with anonymizing or attack tools: {what}",
               {"connections": [{"proto": c.proto, "local": f"{c.local_addr}:{c.local_port}",
                                 "remote": f"{c.foreign_addr}:{c.foreign_port}",
                                 "state": c.state, "label": label} for _, label, c in hits]})


# --- extracted files (memtriage.fileinfo, optional Ghidra) ------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_CANDIDATE = re.compile(r"[13][1-9A-HJ-NP-Za-km-z]{25,34}")


def is_bitcoin_address(text: str) -> bool:
    """A legacy (P2PKH/P2SH) Bitcoin address with a valid Base58Check checksum."""
    import hashlib
    if not _B58_CANDIDATE.fullmatch(text):
        return False
    n = 0
    for ch in text:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    if len(raw) != 25 or raw[0] not in (0x00, 0x05):
        return False
    check = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    return check == raw[21:]


def _file_label(fa) -> str:
    return f"{fa.kind} {fa.file.rsplit('/', 1)[-1]}"


@rule("file_capabilities", requires=("fileanalysis",))
def _file_capabilities(proc, snap, cfg):
    files = snap.files_for(proc.pid)
    if not files:
        return
    for label, group in (cfg.get("groups") or {}).items():
        wanted = {a.lower() for a in group.get("apis") or ()}
        found, where = set(), []
        for fa in files:
            # Imported, or named in the file's strings (resolved at run time).
            names = fa.api_names | {s.lower() for s in fa.strings if s.lower() in wanted}
            hit = names & wanted
            if hit:
                found |= hit
                where.append(_file_label(fa))
        if len(found) >= int(group.get("min", 1)):
            shown = ", ".join(sorted(found)[:5])
            yield ((f"Extracted code can {label}: {shown}"
                    f"{' ...' if len(found) > 5 else ''} (in {', '.join(where[:2])})"),
                   {"capability": label, "apis": sorted(found), "files": where,
                    "weight_override": int(group.get("weight", 0))})


@rule("file_iocs", requires=("fileanalysis",))
def _file_iocs(proc, snap, cfg):
    files = snap.files_for(proc.pid)
    if not files:
        return
    for label, spec in (cfg.get("patterns") or {}).items():
        regex = re.compile(spec["regex"], re.IGNORECASE) if spec.get("regex") else None
        matches, where = [], []
        for fa in files:
            hits = []
            for s in fa.strings:
                if spec.get("check") == "bitcoin":
                    hits += [m.group() for m in _B58_CANDIDATE.finditer(s)
                             if is_bitcoin_address(m.group())]
                elif regex and regex.search(s):
                    hits.append(s)
            if hits:
                matches += hits
                where.append(_file_label(fa))
        if matches:
            unique = list(dict.fromkeys(m.strip() for m in matches))
            shown = "; ".join(u[:70] for u in unique[:3])
            yield ((f"Extracted code contains {label}: {shown}"
                    f"{' ...' if len(unique) > 3 else ''}"),
                   {"indicator": label, "matches": unique[:50], "files": where,
                    "weight_override": int(spec.get("weight", 0))})


@rule("yara_match", requires=("yara",))
def _yara_match(proc, snap, cfg):
    """One signal per YARA rule that matched any of the process's extracted files.
    Weight comes from the rule's meta "score" (0-100) when it has one."""
    by_rule: dict[str, dict] = {}
    for fa in snap.files_for(proc.pid):
        for m in ((fa.yara or {}).get("matches") or []):
            if m["rule"].startswith("("):  # "(scan timed out)" placeholder
                continue
            entry = by_rule.setdefault(m["rule"], {"match": m, "files": [], "strings": []})
            entry["files"].append(_file_label(fa))
            entry["strings"] += m.get("strings", [])[:5]
    scale = float(cfg.get("score_scale", 0.4))
    lo, hi = int(cfg.get("min_weight", 10)), int(cfg.get("max_weight", 40))
    for name, entry in by_rule.items():
        meta = entry["match"].get("meta") or {}
        score = meta.get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            weight = max(lo, min(hi, round(score * scale)))
        else:
            weight = int(cfg.get("default_weight", 30))
        what = meta.get("description") or ", ".join(entry["match"].get("tags") or []) or ""
        family = f" [{meta['family']}]" if meta.get("family") else ""
        yield ((f"YARA rule {name}{family} matched {', '.join(entry['files'][:2])}"
                + (f": {what}" if what else "")),
               {"rule": name, "namespace": entry["match"].get("namespace"),
                "tags": entry["match"].get("tags"), "meta": meta, "files": entry["files"],
                "strings": entry["strings"][:10], "weight_override": weight})


@rule("reputation", requires=("lookups",))
def _reputation(proc, snap, cfg):
    """Opt-in fingerprint lookups (memtriage.lookup) that came back with a verdict."""
    generic = {h.lower() for h in cfg.get("generic_imphashes") or ()}
    for fa in snap.files_for(proc.pid):
        lk = fa.lookups or {}
        label = _file_label(fa)
        vt = lk.get("virustotal") or {}
        if vt.get("found") and vt.get("malicious", 0) > 0:
            bad = int(vt["malicious"])
            strong = bad >= int(cfg.get("vt_malicious_min", 5))
            name = f" ({vt['label']})" if vt.get("label") else ""
            yield ((f"VirusTotal: {bad}/{vt.get('engines', '?')} engines flag {label}{name}"),
                   {"provider": "virustotal", "file": fa.file, "sha256": fa.sha256,
                    "malicious": bad, "label": vt.get("label"), "link": vt.get("link"),
                    "weight_override": int(cfg.get("vt_weight" if strong else
                                                   "vt_low_weight", 0))})
        mb = lk.get("malwarebazaar") or {}
        if mb.get("found"):
            sig = f" ({mb['signature']})" if mb.get("signature") else ""
            yield ((f"MalwareBazaar has {label} as a known malware sample{sig}"),
                   {"provider": "malwarebazaar", "file": fa.file, "sha256": fa.sha256,
                    "signature": mb.get("signature"), "tags": mb.get("tags"),
                    "link": mb.get("link"),
                    "weight_override": int(cfg.get("mb_hash_weight", 0))})
        imp = lk.get("malwarebazaar_imphash") or {}
        if (imp.get("found") and fa.imphash and fa.imphash.lower() not in generic
                and imp.get("signatures")):
            family, count = max(imp["signatures"].items(), key=lambda kv: kv[1])
            total = int(imp.get("samples") or 0)
            if total and count / total >= float(cfg.get("imphash_family_share", 0.5)):
                yield ((f"{label} imports exactly what {count} known {family} sample"
                        f"{'s' if count != 1 else ''} import (imphash {fa.imphash})"),
                       {"provider": "malwarebazaar", "file": fa.file, "imphash": fa.imphash,
                        "family": family, "samples": total, "family_samples": count,
                        "link": imp.get("link"),
                        "weight_override": int(cfg.get("mb_imphash_weight", 0))})


# --- baseline diff (memtriage.baseline) ----------------------------------------------

def _bdiff(snap):
    if snap.baseline_diff is None:
        from memtriage.baseline import Diff
        return Diff()
    return snap.baseline_diff


@rule("new_program", requires=("baseline",))
def _new_program(proc, snap, cfg):
    for pid, name, path in _bdiff(snap).new_processes:
        if pid == proc.pid:
            known = (snap.baseline.processes.get(name.strip().lower())
                     if snap.baseline is not None else None)
            if known:
                yield ((f"{name} ran from {path} here, but only from "
                        f"{', '.join(sorted(known)[:2])} on the baseline machines"),
                       {"path": path, "baseline_paths": sorted(known)[:10]})
            else:
                yield (f"{name} never ran on the baseline machines", {"path": path})


@rule("new_parent", requires=("baseline",))
def _new_parent(proc, snap, cfg):
    for pid, name, parent in _bdiff(snap).new_parents:
        if pid == proc.pid:
            ppid_proc = snap.processes.get(proc.ppid) if proc.ppid is not None else None
            p_time = _time(ppid_proc.create_time) if ppid_proc else None
            c_time = _time(proc.create_time)
            if p_time and c_time and p_time > c_time:
                return  # the parent's PID was reused by a newer process
            yield ((f"{name} was started by {parent}, which never started it on the "
                   f"baseline machines"), {"parent": parent})


@rule("new_module", requires=("baseline",))
def _new_module(proc, snap, cfg):
    # A familiar program loading more of Windows' own DLLs is ordinary (another feature
    # was used); one loading a DLL from elsewhere is worth a look. All are listed in the
    # Baseline tab either way.
    dlls = [d for d in _bdiff(snap).new_modules.get(proc.pid, [])
            if not d.startswith(("\\windows\\",))]
    if dlls:
        names = [d.rsplit("\\", 1)[-1] for d in dlls]
        yield ((f"Loaded {len(dlls)} DLL{'s' if len(dlls) != 1 else ''} it never loaded "
                f"on the baseline machines: {', '.join(names[:5])}"
                f"{' ...' if len(names) > 5 else ''}"), {"modules": dlls[:50]})


@rule("new_listener", requires=("baseline",))
def _new_listener(proc, snap, cfg):
    ports = [(proto, port) for pid, _o, proto, port in _bdiff(snap).new_listeners
             if pid == proc.pid]
    if ports:
        shown = ", ".join(f"{proto} {port}" for proto, port in ports[:5])
        yield (f"Listens on port(s) it never listened on in the baseline: {shown}",
               {"ports": [{"proto": p, "port": n} for p, n in ports]})


# --- handles, services, autostart --------------------------------------------------------

def _strip_namespace(name: str) -> str:
    for prefix in ("\\BaseNamedObjects\\", "Global\\", "Local\\", "Session\\"):
        name = name.removeprefix(prefix)
    return re.sub(r"^\d+\\BaseNamedObjects\\", "", name)


@rule("ioc_match", requires=("iocs",))
def _ioc_match(proc, snap, cfg):
    seen = set()
    for hit in snap.ioc_hits:
        if hit.pid != proc.pid or hit.system or hit.indicator.id in seen:
            continue
        seen.add(hit.indicator.id)
        ind = hit.indicator
        yield ((f"Matches known indicator '{ind.name}' from {Path(ind.source).name}: "
                f"{hit.what}"),
               {"indicator": ind.id, "name": ind.name, "source": ind.source,
                "pattern": ind.pattern, "matched": hit.what})


@rule("known_mutex", requires=("handles",))
def _known_mutex(proc, snap, cfg):
    for pattern, family in (cfg.get("mutexes") or {}).items():
        hits = sorted({m.name for m in snap.mutexes_for(proc.pid)
                       if re.fullmatch(pattern, _strip_namespace(m.name), re.IGNORECASE)})
        if hits:
            yield ((f"Holds the {family} mutex {', '.join(hits)} (malware uses it to avoid "
                   f"running twice)"), {"mutexes": hits, "family": family})


PROCESS_VM_READ = 0x0010


@rule("lsass_access", requires=("handles",))
def _lsass_access(proc, snap, cfg):
    if name_key(proc.name) in name_set(cfg.get("allowed")):
        return
    mask = int(cfg.get("access_mask", PROCESS_VM_READ))
    hits = [h for h in snap.process_handles
            if h.pid == proc.pid and name_key(h.name) == name_key("lsass.exe")
            and (h.access or 0) & mask]
    if hits:
        access = ", ".join(sorted({f"{h.access:#x}" for h in hits}))
        yield ((f"Holds a handle to lsass.exe that can read its memory (access {access}): the "
               f"way credential-theft tools like Mimikatz get at stored passwords"),
               {"target_pid": hits[0].target_pid, "access": [h.access for h in hits]})


_QUOTED = re.compile(r'^"+([^"]+)"')
# Unquoted: the shortest prefix ending in a program extension, so paths with spaces
# ("%ProgramFiles%\Windows Sidebar\Sidebar.exe /autoRun") are kept whole.
_UNQUOTED = re.compile(r"^(.+?\.(?:exe|dll|com|scr|bat|cmd|ps1|vbs|js))(?=\s|$|,)",
                       re.IGNORECASE)
_ENV = {"%systemroot%": "c:\\windows", "%windir%": "c:\\windows",
        "%programfiles%": "c:\\program files",
        "%programfiles(x86)%": "c:\\program files (x86)"}


def program_path(command: str | None) -> str | None:
    """The program a command line or Run value starts, as a normalized path."""
    text = (command or "").strip()
    m = _QUOTED.match(text) or _UNQUOTED.match(text)
    if not m:
        return None
    path = m.group(1).strip()
    low = path.lower()
    for var, value in _ENV.items():
        if low.startswith(var):
            path = value + path[len(var):]
            break
    return normalize_path(path)


def autostart_concern(text: str | None, cfg_writable: dict, cfg_cmd: dict) -> str | None:
    """Why a Run value or service command line is suspicious, or None."""
    if not text:
        return None
    low = " " + text.lower()
    path = program_path(text) or ""
    if path and path.rsplit("\\", 1)[-1][:NAME_LEN] in name_set(cfg_writable.get("allowed_names")):
        return None
    for folder in cfg_writable.get("folders") or ():
        if folder.lower() in path:
            return "starts a program from a user-writable folder"
    for label, pattern in (cfg_cmd.get("patterns") or {}).items():
        if re.search(pattern, low, re.IGNORECASE):
            return f"its command shows {label}"
    if re.search(r"\b(cmd(\.exe)?\s+/c|powershell|mshta|wscript|cscript|rundll32|regsvr32)\b",
                 low):
        return "it launches a shell or script host"
    return None


def _process_image(proc) -> str | None:
    raw = proc.audit_path or proc.path
    return normalize_path(raw) if raw else None


@rule("autostart_entry", requires=("runkeys_user", "runkeys_machine"))
def _autostart(proc, snap, cfg):
    image = _process_image(proc)
    if not image:
        return
    folder = image.rsplit("\\", 1)[0]
    writable = any(f.lower() in image for f in (cfg.get("folders") or ()))
    for a in snap.autostarts:
        target = program_path(a.data)
        if not target:
            continue
        if target == image:
            # Plenty of legitimate software registers itself (VBoxTray in both test
            # images): only a program in a user-writable folder, or a suspicious-looking
            # Run value, counts.
            concern = autostart_concern(a.data, cfg.get("_writable") or {},
                                        cfg.get("_cmdline") or {})
            if not (writable or concern):
                continue
            yield (f"Registered to start automatically: Run value '{a.name}' in {a.key}",
                   {"key": a.key, "name": a.name, "data": a.data, "match": "program",
                    "weight_override": int(cfg.get("weight", 25))})
        elif writable and target.rsplit("\\", 1)[0] == folder:
            yield ((f"Its folder is registered to start automatically: Run value '{a.name}' "
                   f"launches {a.data.strip(chr(34))}"),
                   {"key": a.key, "name": a.name, "data": a.data, "match": "folder",
                    "weight_override": int(cfg.get("folder_weight", 20))})


@rule("suspicious_service", requires=("svcscan",))
def _service(proc, snap, cfg):
    writable = (cfg.get("_writable") or {})
    cmd = (cfg.get("_cmdline") or {})
    for s in snap.services:
        if s.pid != proc.pid:
            continue
        why = autostart_concern(s.binary or s.binary_registry, writable, cmd)
        if why:
            yield (f"Runs as service '{s.name}', and {why}: {s.binary or s.binary_registry}",
                   {"service": s.name, "binary": s.binary, "state": s.state})


# --- system findings (not tied to one running process) -------------------------------------

@dataclass
class SystemFinding:
    id: str
    weight: int
    reason: str
    evidence: dict
    pids: list[int]
    attack: list[str] = field(default_factory=list)

    def to_dict(self, config: dict) -> dict:
        return {"id": self.id, "weight": self.weight, "severity": severity(self.weight, config),
                "reason": self.reason, "evidence": self.evidence, "pids": self.pids,
                "attack": self.attack}


def system_findings(snap: Snapshot, config: dict) -> list[SystemFinding]:
    """Findings that don't belong to one running process: suspicious Run/RunOnce values,
    services and scheduled tasks (the program may not be running at capture time), and
    suspicious commands typed into consoles."""
    rules = config.get("rules") or {}
    cfg = rules.get("system_persistence") or {}
    writable, cmd = rules.get("user_writable_path") or {}, rules.get("suspicious_cmdline") or {}
    images = {}
    for p in snap.processes.values():
        img = _process_image(p)
        if img:
            images.setdefault(img, []).append(p.pid)
    out = []
    if cfg.get("enabled", True):
        out += _persistence(snap, cfg, writable, cmd, images)
    out += _console_commands(snap, rules.get("console_history") or {}, cmd)
    ioc_cfg = rules.get("ioc_match") or {}
    if ioc_cfg.get("enabled", True):
        seen = set()
        for hit in snap.ioc_hits:
            if not hit.system or (hit.indicator.id, hit.what) in seen:
                continue
            seen.add((hit.indicator.id, hit.what))
            ind = hit.indicator
            out.append(SystemFinding(
                "ioc_match", int(ioc_cfg.get("weight", 40)),
                f"Matches known indicator '{ind.name}' from {Path(ind.source).name}: "
                f"{hit.what}",
                {"indicator": ind.id, "name": ind.name, "source": ind.source,
                 "pattern": ind.pattern, "matched": hit.what},
                [hit.pid] if hit.pid is not None else []))
    out += _baseline_system_findings(snap, config, out, images)
    for f in out:
        f.attack = techniques_for(f.id, f.evidence)
    out.sort(key=lambda f: -f.weight)
    return out


def command_concerns(text: str, cfg_console: dict, cfg_cmd: dict) -> list[str]:
    """Labels of the attacker patterns a typed command matches: suspicious_cmdline's
    patterns plus console_history's own (accounts, log clearing, ...)."""
    low = " " + text
    out = []
    for patterns in (cfg_cmd.get("patterns") or {}, cfg_console.get("patterns") or {}):
        for label, pattern in patterns.items():
            if label not in out and re.search(pattern, low, re.IGNORECASE):
                out.append(label)
    return out


def _console_commands(snap, cfg, cmd_cfg) -> list[SystemFinding]:
    if not cfg.get("enabled", True):
        return []
    out = []
    for c in snap.commands:
        matched = command_concerns(c.command, cfg, cmd_cfg)
        if not matched:
            continue
        shown = c.command if len(c.command) <= 150 else c.command[:147] + "..."
        out.append(SystemFinding(
            "console_command", int(cfg.get("weight", 25)),
            f"Typed into {c.application or 'a console'} ({', '.join(matched)}): {shown}",
            {"command": c.command, "application": c.application, "host_pid": c.pid,
             "slot": c.slot, "matched": matched}, [c.pid]))
    return out


def _persistence(snap, cfg, writable, cmd, images) -> list[SystemFinding]:
    out = []
    for t in snap.tasks:
        why = autostart_concern(t.command, writable, cmd) if t.action else None
        if not why:
            continue
        target = program_path(t.command)
        pids = images.get(target, []) if target else []
        state = "" if t.enabled is None else (" (enabled)" if t.enabled else " (disabled)")
        trigger = f", trigger: {t.trigger}" if t.trigger else ""
        out.append(SystemFinding(
            "suspicious_task", int(cfg.get("task_weight", 35)),
            f"Scheduled task '{t.name}'{state}{trigger} {why}: {t.command}",
            {"task": t.name, "key": t.key, "action": t.action, "arguments": t.arguments,
             "trigger": t.trigger, "enabled": t.enabled, "created": t.created,
             "last_run": t.last_run, "program": target}, pids))
    for a in snap.autostarts:
        why = autostart_concern(a.data, writable, cmd)
        if not why:
            continue
        target = program_path(a.data)
        pids = images.get(target, []) if target else []
        where = "each logon of that user" if a.user_hive else "every boot"
        running = (f" (running: PID {', '.join(map(str, pids))})" if pids
                   else " (not running at capture time)")
        out.append(SystemFinding(
            "autostart_run_key", int(cfg.get("run_key_weight", 30)),
            f"Autostart entry '{a.name}' runs at {where} and {why}: {a.data.strip(chr(34))}"
            f"{running}",
            {"key": a.key, "name": a.name, "data": a.data, "last_write": a.last_write,
             "program": target}, pids))
    for s in snap.services:
        why = autostart_concern(s.binary or s.binary_registry, writable, cmd)
        if not why:
            continue
        out.append(SystemFinding(
            "suspicious_service", int(cfg.get("service_weight", 35)),
            f"Service '{s.name}' ({s.state or 'state unknown'}, {s.start or ''}) {why}: "
            f"{s.binary or s.binary_registry}",
            {"service": s.name, "display": s.display, "binary": s.binary,
             "binary_registry": s.binary_registry, "state": s.state, "start": s.start},
            [s.pid] if s.pid else []))
    return out


def _baseline_system_findings(snap, config, existing, images) -> list[SystemFinding]:
    """Services and autostart entries the baseline machines don't have. Ones already
    flagged as persistence just get a note instead of a second finding."""
    d = snap.baseline_diff
    if d is None:
        return []
    cfg = config.get("baseline") or {}
    out = []
    flagged_runs = {(f.evidence.get("key"), f.evidence.get("name")): f for f in existing
                    if f.id == "autostart_run_key"}
    flagged_services = {f.evidence.get("service"): f for f in existing
                        if f.id == "suspicious_service"}
    for a in d.new_autostarts:
        if (a.key, a.name) in flagged_runs:
            f = flagged_runs[(a.key, a.name)]
            f.reason += " [not in the baseline]"
            f.evidence["new_since_baseline"] = True
            continue
        target = program_path(a.data)
        pids = images.get(normalize_path(target), []) if target else []
        where = "each logon of that user" if a.user_hive else "every boot"
        out.append(SystemFinding(
            "baseline_new_autostart", int(cfg.get("new_autostart_weight", 20)),
            f"Autostart entry '{a.name}' (runs at {where}) is not in the baseline: "
            f"{a.data.strip(chr(34))}",
            {"key": a.key, "name": a.name, "data": a.data, "last_write": a.last_write,
             "program": target}, pids))
    for name, prog, changed in d.new_services:
        if name in flagged_services:
            f = flagged_services[name]
            f.reason += (" [binary differs from the baseline]" if changed
                         else " [not in the baseline]")
            f.evidence["new_since_baseline"] = True
            continue
        svc = next((s for s in snap.services if s.name == name), None)
        what = ("now runs a different program than on the baseline machines"
                if changed else "is not in the baseline")
        out.append(SystemFinding(
            "baseline_new_service", int(cfg.get("new_service_weight", 20)),
            f"Service '{name}' {what}: {(svc.binary or svc.binary_registry) if svc else prog}",
            {"service": name, "binary": svc.binary if svc else None,
             "binary_registry": svc.binary_registry if svc else None,
             "state": svc.state if svc else None, "changed": changed,
             "baseline_program": (snap.baseline.services.get(name.lower())
                                  if changed else None)},
            [svc.pid] if svc and svc.pid else []))
    flagged_tasks = {f.evidence.get("task"): f for f in existing if f.id == "suspicious_task"}
    for t in d.new_tasks:
        if t.name in flagged_tasks:
            f = flagged_tasks[t.name]
            f.reason += " [not in the baseline]"
            f.evidence["new_since_baseline"] = True
            continue
        what = (f": {t.command}" if t.command else
                f" (trigger: {t.trigger or 'unknown'}"
                + (f", created {t.created}" if t.created else "") + ")")
        target = program_path(t.command) if t.command else None
        out.append(SystemFinding(
            "baseline_new_task", int(cfg.get("new_task_weight", 20)),
            f"Scheduled task '{t.name}' is not in the baseline{what}",
            {"task": t.name, "key": t.key, "action": t.action, "arguments": t.arguments,
             "trigger": t.trigger, "created": t.created, "last_run": t.last_run,
             "program": target},
            images.get(normalize_path(target), []) if target else []))
    return out


# --- engine ----------------------------------------------------------------------------

@dataclass
class ScoreResult:
    findings: list[ProcessFinding]
    skipped_rules: dict[str, list[str]]  # rule id -> plugins that were missing
    config: dict
    system: list = field(default_factory=list)  # SystemFinding

    def to_dict(self) -> dict:
        counts: dict[str, int] = {}
        items = []
        for f in self.findings:
            label = severity(f.score, self.config)
            counts[label] = counts.get(label, 0) + 1
            items.append({**f.to_dict(), "severity": label})
        return {"summary": counts, "skipped_rules": self.skipped_rules, "findings": items,
                "system": [f.to_dict(self.config) for f in self.system]}


# Inputs that only exist when the user opts in (fingerprint lookups send hashes to
# outside services). Never running them is a choice, not a gap worth reporting.
OPT_IN_INPUTS = {"lookups", "baseline", "iocs"}


BASELINE_RULES = {"new_program", "new_parent", "new_module", "new_listener"}


def _discount_known(finding, base, config) -> None:
    """Signals the clean baseline machines raised too: kept, but weighted down."""
    from memtriage.baseline import signal_key
    factor = float((config.get("baseline") or {}).get("known_signal_discount", 0.25))
    for i, s in enumerate(finding.signals):
        if s.id in BASELINE_RULES:
            continue
        if signal_key(s.id, finding.process.name, s.evidence) in base.signals:
            finding.signals[i] = Signal(
                s.id, round(s.weight * factor),
                f"{s.reason} [also on the baseline machines: x{factor:g}]",
                {**s.evidence, "baseline": "known", "pre_baseline_weight": s.weight},
                s.attack)


def score_snapshot(snap: Snapshot, config: dict | None = None) -> ScoreResult:
    config = config or load_config()
    rule_cfgs = config.get("rules") or {}

    active, skipped = [], {}
    for rule_id, r in RULES.items():
        cfg = rule_cfgs.get(rule_id) or {}
        if not cfg.get("enabled", True):
            continue
        missing = [p for p in r.requires if not snap.plugin_ok.get(p, False)]
        if missing and all(p in OPT_IN_INPUTS and p not in snap.plugin_ok for p in missing):
            continue  # an opt-in step nobody asked for isn't "unchecked evidence"
        if missing:
            skipped[rule_id] = missing  # can't tell "clean" from "unchecked": say so
            continue
        if rule_id in ("suspicious_service", "autostart_entry"):
            cfg = {**cfg, "_writable": rule_cfgs.get("user_writable_path") or {},
                   "_cmdline": rule_cfgs.get("suspicious_cmdline") or {}}
            if rule_id == "autostart_entry":
                cfg.setdefault("folders", cfg["_writable"].get("folders"))
        active.append((r, cfg))

    sensitive = config.get("sensitive_processes") or {}
    sens_names = name_set(sensitive.get("names")) if sensitive.get("enabled", True) else set()
    sens_rules = set(sensitive.get("rules") or ())
    multiplier = float(sensitive.get("multiplier", 1))

    findings = []
    for proc in snap.processes.values():
        finding = ProcessFinding(proc)
        is_sensitive = name_key(proc.name) in sens_names
        for r, cfg in active:
            weight = int(cfg.get("weight", 0))
            boosted = is_sensitive and r.id in sens_rules and multiplier != 1
            for reason, evidence in r.fn(proc, snap, cfg):
                w = weight
                if "weight_override" in evidence:  # rules with per-group weights
                    evidence = dict(evidence)
                    w = int(evidence.pop("weight_override"))
                attack = techniques_for(r.id, evidence, cfg)
                if boosted:
                    evidence = {**evidence, "base_weight": w, "multiplier": multiplier}
                    reason = (f"{reason} [x{multiplier:g}: {proc.name} is a sensitive "
                              f"process]")
                    finding.signals.append(Signal(r.id, round(w * multiplier), reason,
                                                  evidence, attack))
                else:
                    finding.signals.append(Signal(r.id, w, reason, evidence, attack))
        if snap.baseline is not None:
            _discount_known(finding, snap.baseline, config)
        finding.signals.sort(key=lambda s: -s.weight)
        findings.append(finding)

    findings.sort(key=lambda f: (-f.score, f.process.pid))
    # System-level checks that need a plugin of their own.
    for rule_id, plugin, cfg_key in (("console_command", "cmdhistory", "console_history"),
                                     ("suspicious_task", "schtasks", "system_persistence")):
        if ((rule_cfgs.get(cfg_key) or {}).get("enabled", True)
                and not snap.plugin_ok.get(plugin, False)):
            skipped[rule_id] = [plugin]
    return ScoreResult(findings, skipped, config, system_findings(snap, config))
