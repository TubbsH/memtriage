"""Indicator sweep: check a case against lists of known-bad indicators.

Two kinds of list are read:

- **STIX 2.1** bundles (a memtriage ``stix`` export of another machine, or a threat feed):
  every ``indicator`` object with a STIX pattern. Patterns are evaluated for the object
  types a memory image can answer: file hashes and names (extracted programs and process
  images), processes (name, command line, including commands typed into consoles), IP
  addresses (connections), domain names and URLs (strings in extracted code and command
  lines), mutexes, and registry keys (Run/RunOnce values and scheduled tasks). Indicators
  about anything else (email addresses, certificates, ...) are counted as unsupported.
- **Plain text**, one indicator per line, ``#`` for comments. The type is recognized from
  the value (SHA-256 / SHA-1 / MD5 hashes, IPv4 and IPv6 addresses and CIDR ranges, URLs,
  domains, program file names) or given as a prefix: ``sha256:``, ``sha1:``, ``md5:``,
  ``imphash:``, ``ip:``, ``domain:``, ``url:``, ``mutex:``, ``file:``, ``process:``,
  ``cmdline:``, ``regkey:``.

A match is evidence: it becomes an ``ioc_match`` signal on the process (or a system
finding for registry keys and typed commands) that names the indicator and its source.
Nothing leaves the computer: the lists are read from disk and compared locally.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

PROGRAM_EXTENSIONS = (".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
                      ".jse", ".hta", ".lnk", ".com", ".cpl", ".msi", ".jar", ".wsf")
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
                     re.IGNORECASE)
_HEX = re.compile(r"^[0-9a-f]+$", re.IGNORECASE)


# --- the indicators ----------------------------------------------------------------------
@dataclass(frozen=True)
class Check:
    """One comparison of a STIX pattern: ``object:path op 'value'``."""
    obj: str      # file, process, ipv4-addr, ipv6-addr, domain-name, url, mutex, ...
    path: str     # normalized: lower case, quotes removed (hashes.sha-256, name, ...)
    op: str       # "=", "LIKE" or "MATCHES"
    value: str


@dataclass
class Indicator:
    id: str
    name: str
    source: str                       # file the indicator came from
    groups: list[list[Check]]         # any group may match; every check of a group must
    pattern: str = ""
    description: str = ""


@dataclass
class IndicatorSet:
    indicators: list[Indicator] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    unsupported: int = 0              # indicators about things memory can't answer

    def summary(self) -> str:
        text = f"{len(self.indicators)} indicator(s) from {len(self.sources)} list(s)"
        if self.unsupported:
            text += f" ({self.unsupported} not checkable in memory)"
        return text


# --- STIX patterns ---------------------------------------------------------------------
_COMPARISON = re.compile(
    r"([a-z0-9-]+):((?:[a-z0-9_\-]+|'[^']*'|\[\*\]|\[\d+\]|\.)+)\s*"
    r"(=|LIKE|MATCHES)\s*'((?:[^'\\]|\\.)*)'", re.IGNORECASE)


def _unescape(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text)


def _observations(pattern: str) -> list[tuple[str, str]]:
    """Top-level ``[...]`` observations with the connector before each (AND, OR, ...)."""
    out, depth, start, quote, i, conn_start = [], 0, 0, False, 0, 0
    while i < len(pattern):
        ch = pattern[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == "'":
                quote = False
        elif ch == "'":
            quote = True
        elif ch == "[":
            if depth == 0:
                start = i + 1
                connector = pattern[conn_start:i].strip().upper()
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                out.append((connector, pattern[start:i]))
                conn_start = i + 1
        i += 1
    return out


def _observation_groups(text: str) -> list[list[Check]] | None:
    """An observation as OR-of-AND groups, or None if it uses unsupported syntax."""
    groups: list[list[Check]] = [[]]
    pos = 0
    for m in _COMPARISON.finditer(text):
        between = re.sub(r"[()\s]", " ", text[pos:m.start()]).strip().upper()
        if between == "OR":
            groups.append([])
        elif between not in ("", "AND"):
            return None  # NOT, !=, IN, ... : not evaluated
        obj, path, op, value = m.groups()
        groups[-1].append(Check(obj.lower(), path.lower().replace("'", ""), op.upper(),
                                _unescape(value)))
        pos = m.end()
    if re.sub(r"[()\s]", "", text[pos:]) or not any(groups):
        return None
    return groups


def parse_pattern(pattern: str) -> list[list[Check]] | None:
    """A STIX pattern as alternative groups of checks (all checks of one group must
    hold), or None when it can't be evaluated."""
    obs = _observations(pattern)
    if not obs:
        return None
    segments: list[list[list[list[Check]]]] = [[]]  # OR-separated runs of AND'ed obs
    for i, (connector, text) in enumerate(obs):
        groups = _observation_groups(text)
        if groups is None:
            return None
        if i and connector.startswith("OR"):
            segments.append([])
        elif i and not (connector.startswith(("AND", "FOLLOWEDBY"))):
            return None
        segments[-1].append(groups)
    out: list[list[Check]] = []
    for seg in segments:
        combined: list[list[Check]] = [[]]
        for groups in seg:  # AND of observations: every combination of their groups
            combined = [a + b for a in combined for b in groups]
        out += combined
    return out


def _from_stix(data, source: str, out: IndicatorSet) -> None:
    objects = data.get("objects", [data]) if isinstance(data, dict) else data
    for obj in objects or []:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        if obj.get("pattern_type", "stix") != "stix" or obj.get("revoked"):
            out.unsupported += 1
            continue
        groups = parse_pattern(obj.get("pattern") or "")
        if not groups or not any(all(c.obj in SUPPORTED for c in g) for g in groups):
            out.unsupported += 1
            continue
        out.indicators.append(Indicator(
            id=obj.get("id") or f"{source}#{len(out.indicators)}",
            name=obj.get("name") or obj.get("pattern"), source=source, groups=groups,
            pattern=obj.get("pattern") or "", description=obj.get("description") or ""))


# --- plain text lists ---------------------------------------------------------------------
def _text_checks(value: str) -> list[list[Check]] | None:
    kind, _, rest = value.partition(":")
    kind = kind.strip().lower()
    prefixed = {
        "sha256": [[Check("file", "hashes.sha-256", "=", rest.strip().lower())]],
        "sha1": [[Check("file", "hashes.sha-1", "=", rest.strip().lower())]],
        "md5": [[Check("file", "hashes.md5", "=", rest.strip().lower())]],
        "imphash": [[Check("file", "extensions.windows-pebinary-ext.imphash", "=",
                           rest.strip().lower())]],
        "ip": None, "domain": [[Check("domain-name", "value", "=", rest.strip())]],
        "url": [[Check("url", "value", "=", rest.strip())]],
        "mutex": [[Check("mutex", "name", "=", rest.strip())]],
        "file": [[Check("file", "name", "=", rest.strip())]],
        "process": [[Check("process", "name", "=", rest.strip())]],
        "cmdline": [[Check("process", "command_line", "=", rest.strip())]],
        "regkey": [[Check("windows-registry-key", "key", "=", rest.strip())]],
    }
    if kind in prefixed and rest.strip() and not value.lower().startswith(("http:", "https:")):
        if kind != "ip":
            return prefixed[kind]
        value = rest.strip()
    v = value.strip()
    low = v.lower()
    if _HEX.match(v):
        if len(v) == 64:
            return [[Check("file", "hashes.sha-256", "=", low)]]
        if len(v) == 40:
            return [[Check("file", "hashes.sha-1", "=", low)]]
        if len(v) == 32:  # an MD5 or an import hash: both are 32 hex digits
            return [[Check("file", "hashes.md5", "=", low)],
                    [Check("file", "extensions.windows-pebinary-ext.imphash", "=", low)]]
    try:
        net = ipaddress.ip_network(v, strict=False)
        return [[Check("ipv4-addr" if net.version == 4 else "ipv6-addr", "value", "=", v)]]
    except ValueError:
        pass
    if low.startswith(("http://", "https://", "hxxp://", "hxxps://")):
        return [[Check("url", "value", "=", re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE))]]
    defanged = v.replace("[.]", ".").replace("(.)", ".")
    if low.endswith(PROGRAM_EXTENSIONS) and "\\" not in v and "/" not in v:
        return [[Check("file", "name", "=", v)]]
    if _DOMAIN.match(defanged):
        return [[Check("domain-name", "value", "=", defanged)]]
    return None


def _from_text(text: str, source: str, out: IndicatorSet) -> None:
    for n, line in enumerate(text.splitlines(), 1):
        value = line.split("#", 1)[0].strip().strip(",;\"")
        if not value:
            continue
        groups = _text_checks(value)
        if groups is None:
            out.unsupported += 1
            continue
        out.indicators.append(Indicator(id=f"{Path(source).name}:{n}", name=value,
                                        source=source, groups=groups))


def load(paths) -> IndicatorSet:
    """Read indicator lists (STIX JSON or plain text). Raises ValueError for a file that
    is neither, OSError if it can't be read."""
    out = IndicatorSet()
    for p in paths:
        p = Path(p)
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        out.sources.append(str(p))
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                data = json.loads(text)
            except ValueError as exc:
                raise ValueError(f"{p.name} looks like JSON but isn't valid: {exc}") from exc
            before = len(out.indicators) + out.unsupported
            _from_stix(data, str(p), out)
            if len(out.indicators) + out.unsupported == before:
                raise ValueError(f"{p.name} has no STIX indicator objects")
        else:
            _from_text(text, str(p), out)
    return out


# --- matching ------------------------------------------------------------------------------
SUPPORTED = {"file", "process", "ipv4-addr", "ipv6-addr", "domain-name", "url", "mutex",
             "windows-registry-key"}


@dataclass
class Hit:
    indicator: Indicator
    pid: int | None        # the process it was found in (None: registry, system-wide)
    what: str              # what matched, in words
    system: bool = False   # a system finding (registry key, typed command)


@dataclass
class _Candidate:
    props: dict[str, str]
    pid: int | None
    label: str
    system: bool = False


def _like(pattern: str) -> re.Pattern:
    out = "".join(".*" if ch == "%" else "." if ch == "_" else re.escape(ch) for ch in pattern)
    return re.compile(f"^{out}$", re.IGNORECASE | re.DOTALL)


def _norm(text: str) -> str:
    return " ".join(str(text).split()).casefold()


def _value_ok(check: Check, actual: str | None) -> bool:
    if actual is None or actual == "":
        return False
    if check.op == "LIKE":
        return bool(_like(check.value).match(actual))
    if check.op == "MATCHES":
        try:
            return bool(re.search(check.value, actual))
        except re.error:
            return False
    if check.obj in ("ipv4-addr", "ipv6-addr") and "/" in check.value:
        try:
            return ipaddress.ip_address(actual) in ipaddress.ip_network(check.value,
                                                                        strict=False)
        except ValueError:
            return False
    return _norm(check.value) == _norm(actual)


class CaseIndex:
    """What a loaded case can be checked against, built once per case."""

    def __init__(self, loaded):
        from memtriage.stix import TASK_TREE, _strip_mutex, registry_key
        snap = loaded.snapshot
        self.root = loaded.root
        self.files = snap.files
        self.objects: dict[str, list[_Candidate]] = {k: [] for k in SUPPORTED}
        for f in snap.files:
            self.objects["file"].append(_Candidate(
                {"hashes.sha-256": f.sha256, "hashes.sha256": f.sha256,
                 "extensions.windows-pebinary-ext.imphash": f.imphash or "",
                 "name": Path(f.file).name},
                f.pid, f"extracted file {Path(f.file).name} of {f.process} (PID {f.pid})"))
        for p in snap.processes.values():
            image = (p.audit_path or p.path or "").replace("/", "\\")
            names = {p.name, image.rsplit("\\", 1)[-1]} - {""}
            for n in names:
                self.objects["file"].append(_Candidate(
                    {"name": n}, p.pid, f"program of {p.name} (PID {p.pid}): {image or n}"))
            self.objects["process"].append(_Candidate(
                {"name": p.name, "command_line": p.cmdline or "", "pid": str(p.pid)},
                p.pid, f"{p.name} (PID {p.pid})"
                + (f": {p.cmdline}" if p.cmdline else "")))
        for c in snap.commands:
            self.objects["process"].append(_Candidate(
                {"command_line": c.command}, c.pid,
                f"typed into {c.application or 'a console'} (console PID {c.pid}): "
                f"{c.command}", system=True))
        for c in snap.connections:
            addr = (c.foreign_addr or "").strip("[]")
            if addr and addr not in ("*", "0.0.0.0", "::"):
                kind = "ipv6-addr" if ":" in addr else "ipv4-addr"
                owner = snap.processes.get(c.pid)
                who = owner.name if owner else (c.owner or "?")
                self.objects[kind].append(_Candidate(
                    {"value": addr}, c.pid,
                    f"{who} (PID {c.pid}) {c.proto} connection to {addr}:{c.foreign_port}"))
        for m in snap.mutexes:
            self.objects["mutex"].append(_Candidate(
                {"name": _strip_mutex(m.name)}, m.pid,
                f"{m.process} (PID {m.pid}) holds mutex {m.name}"))
        for a in snap.autostarts:
            key = registry_key(a.key) or a.key
            self.objects["windows-registry-key"].append(_Candidate(
                {"key": key, "values[*].name": a.name, "values[*].data": a.data}, None,
                f"Run value '{a.name}' in {key}: {a.data}", system=True))
        for t in snap.tasks:
            self.objects["windows-registry-key"].append(_Candidate(
                {"key": f"{TASK_TREE}\\{t.name}"}, None, f"scheduled task '{t.name}'",
                system=True))
        # text to search for domains and URLs: extracted strings and command lines
        self.texts: list[tuple[str, int | None, str, bool]] = []
        for f in snap.files:
            joined = "\n".join(f.strings or [])
            self.texts.append((joined.casefold(), f.pid,
                               f"strings of {Path(f.file).name} ({f.process}, PID {f.pid})",
                               False))
        for p in snap.processes.values():
            if p.cmdline:
                self.texts.append((p.cmdline.casefold(), p.pid,
                                   f"command line of {p.name} (PID {p.pid})", False))
        for c in snap.commands:
            self.texts.append((c.command.casefold(), c.pid,
                               f"command typed into {c.application or 'a console'}", True))
        self._old_hashes_done = False

    def _add_old_hashes(self) -> None:
        """MD5 / SHA-1 for files analyzed before memtriage recorded them."""
        if self._old_hashes_done:
            return
        from memtriage.fileinfo import read_extracted
        self._old_hashes_done = True
        files = {f.file: f for f in self.files}
        for cand in self.objects["file"]:
            if "hashes.sha-256" not in cand.props:
                continue
            f = next((x for x in files.values() if x.sha256 == cand.props["hashes.sha-256"]),
                     None)
            md5, sha1 = (f.md5, f.sha1) if f else (None, None)
            if f and not (md5 and sha1):
                data = read_extracted(self.root, f.file)
                if data is not None:
                    md5, sha1 = hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest()
            cand.props.update({"hashes.md5": md5 or "", "hashes.sha-1": sha1 or "",
                               "hashes.sha1": sha1 or ""})

    def _text_hits(self, check: Check) -> list[_Candidate]:
        value = check.value.casefold()
        if check.op != "=" or not value:
            return []
        if check.obj == "domain-name":
            rx = re.compile(r"(?<![a-z0-9.-])" + re.escape(value) + r"(?![a-z0-9-])")
            found = [t for t in self.texts if rx.search(t[0])]
        else:
            found = [t for t in self.texts if value in t[0]]
        return [_Candidate({}, pid, label, system) for _text, pid, label, system in found]

    def match(self, ind: Indicator) -> list[Hit]:
        hits: list[Hit] = []
        for group in ind.groups:
            if any(c.obj not in SUPPORTED for c in group):
                continue
            if any(c.path.startswith("hashes.") and c.path.endswith(("md5", "sha-1", "sha1"))
                   for c in group):
                self._add_old_hashes()
            by_obj: dict[str, list[Check]] = {}
            for c in group:
                by_obj.setdefault(c.obj, []).append(c)
            found: list[_Candidate] = []
            for obj, checks in by_obj.items():
                if obj in ("domain-name", "url"):
                    cands = []
                    for c in checks:
                        cands = self._text_hits(c)
                        if not cands:
                            break
                else:
                    cands = [cand for cand in self.objects[obj]
                             if all(_value_ok(c, cand.props.get(c.path)) for c in checks)]
                if not cands:
                    found = []
                    break
                found += cands
            for cand in found:
                hit = Hit(ind, cand.pid, cand.label, cand.system or cand.pid is None)
                if not any(h.pid == hit.pid and h.what == hit.what for h in hits):
                    hits.append(hit)
        return hits


def match_case(loaded, indicators: IndicatorSet) -> list[Hit]:
    index = CaseIndex(loaded)
    hits: list[Hit] = []
    for ind in indicators.indicators:
        hits += index.match(ind)
    return hits
