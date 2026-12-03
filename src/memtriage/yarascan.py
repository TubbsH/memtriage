"""YARA scanning of the files memtriage extracted.

Rules come from memtriage's own small starter set (``memtriage/data/yara``), from folders
the user adds (``--yara DIR``, the app's Tools → YARA rules folder, or the
``MEMTRIAGE_YARA_RULES`` environment variable, several folders separated by ``;``), in
that order. Each file is compiled on its own first, so one broken community rule file is
reported and skipped instead of disabling every rule. Matches are stored as facts in each
file's analysis JSON; the ``yara_match`` scoring rule turns them into signals.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

BUNDLED = Path(__file__).parent / "data" / "yara"
RULE_SUFFIXES = (".yar", ".yara")
MAX_STRINGS_PER_RULE = 20
MAX_SNIPPET = 64
SCAN_TIMEOUT_S = 60
# Variables that popular public rule sets (e.g. signature-base) expect a scanner to set.
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}


@dataclass
class RuleSet:
    rules: object | None                 # compiled yara.Rules, or None if nothing compiled
    files: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    fingerprint: str = ""

    @property
    def count(self) -> int:
        return sum(1 for _ in self.rules) if self.rules is not None else 0


def rule_dirs(extra: list[str | Path] | None = None, include_bundled: bool = True
              ) -> list[Path]:
    dirs = [BUNDLED] if include_bundled else []
    dirs += [Path(d) for d in (extra or []) if d]
    env = os.environ.get("MEMTRIAGE_YARA_RULES", "")
    dirs += [Path(d) for d in env.split(os.pathsep) if d.strip()]
    seen, out = set(), []
    for d in dirs:
        key = str(d.resolve()) if d.exists() else str(d)
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


def rule_files(dirs: list[Path]) -> list[Path]:
    files = []
    for d in dirs:
        if d.is_file() and d.suffix.lower() in RULE_SUFFIXES:
            files.append(d)
        elif d.is_dir():
            files += sorted(p for p in d.rglob("*") if p.suffix.lower() in RULE_SUFFIXES)
    return files


def load_rules(extra: list[str | Path] | None = None, include_bundled: bool = True
               ) -> RuleSet:
    """Compile every rule file it can; report the ones it can't."""
    import yara

    good: dict[str, str] = {}
    errors: dict[str, str] = {}
    digest = hashlib.sha256()
    for i, path in enumerate(rule_files(rule_dirs(extra, include_bundled))):
        try:
            yara.compile(filepath=str(path), externals=EXTERNALS)
        except (yara.SyntaxError, yara.Error) as exc:
            errors[str(path)] = str(exc)[:300]
            continue
        good[f"{path.stem}_{i}"] = str(path)
        digest.update(path.read_bytes())
    if not good:
        return RuleSet(None, [], errors, "")
    rules = yara.compile(filepaths=good, externals=EXTERNALS)
    return RuleSet(rules, list(good.values()), errors, digest.hexdigest()[:16])


def _snippet(data: bytes) -> str:
    data = data[:MAX_SNIPPET]
    if all(32 <= b < 127 for b in data):
        return data.decode("ascii")
    if len(data) % 2 == 0 and all(32 <= b < 127 for b in data[::2]) and not any(data[1::2]):
        return data.decode("utf-16-le") + "  (UTF-16)"
    return data.hex(" ")


def scan(ruleset: RuleSet, data: bytes, filename: str = "") -> list[dict]:
    """Match ``data`` against the rules. Returns JSON-safe match records."""
    if ruleset.rules is None:
        return []
    import yara

    ext = Path(filename).suffix.lstrip(".")
    try:
        matches = ruleset.rules.match(
            data=data, timeout=SCAN_TIMEOUT_S,
            externals={**EXTERNALS, "filename": Path(filename).name, "filepath": filename,
                       "extension": ext})
    except yara.TimeoutError:
        return [{"rule": "(scan timed out)", "namespace": "", "tags": [], "meta": {},
                 "strings": []}]
    out = []
    for m in matches:
        strings = []
        for s in m.strings:
            for inst in s.instances:
                strings.append({"id": s.identifier, "offset": inst.offset,
                                "data": _snippet(bytes(inst.matched_data))})
                if len(strings) >= MAX_STRINGS_PER_RULE:
                    break
            if len(strings) >= MAX_STRINGS_PER_RULE:
                break
        meta = {k: v if isinstance(v, (int, float, bool)) else str(v)
                for k, v in (m.meta or {}).items()}
        out.append({"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags),
                    "meta": meta, "strings": strings})
    return out
