"""Static facts about the files memtriage extracted: imports and strings.

This part needs no Ghidra and runs in a second or two per file. It records facts only;
the scoring rules (``file_capabilities``, ``file_iocs``) decide what is suspicious, so
re-scoring with another ``scoring.yaml`` never needs the files again. Quarantined files
are decoded in memory and never written back to disk raw.

One JSON per extracted file: ``case/analysis/<file name>.json``. The optional Ghidra
stage (:mod:`memtriage.ghidra_worker`) adds ``"ghidra": {...}`` to the same file.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ANALYSIS_DIR = "analysis"
MAX_STRINGS = 20000
MIN_STRING = 6

_ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_STRING)
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_STRING)


@dataclass
class FileAnalysis:
    file: str                 # path relative to the case root (dumps/...)
    pid: int
    process: str
    kind: str                 # "executable" or "region"
    size: int
    sha256: str
    is_pe: bool
    arch: str | None = None   # "x86" / "x64" for PE files
    imports: list[str] = field(default_factory=list)   # "kernel32.dll!CreateFileW"
    strings: list[str] = field(default_factory=list)
    ghidra: dict | None = None
    yara: dict | None = None   # {"fingerprint": rules hash, "matches": [...]}
    imphash: str | None = None  # import-table hash: survives being loaded into memory
    lookups: dict | None = None  # fingerprint lookups (memtriage.lookup), opt-in
    md5: str | None = None    # for indicator lists that use older hashes
    sha1: str | None = None
    analyzed_at: str | None = None

    @property
    def api_names(self) -> set[str]:
        """Imported function names, lower-case, without the DLL."""
        return {i.rsplit("!", 1)[-1].lower() for i in self.imports}


def extract_strings(data: bytes, limit: int = MAX_STRINGS) -> list[str]:
    """Printable ASCII and UTF-16LE runs of at least MIN_STRING characters, unique, in
    order of first appearance."""
    seen: dict[str, None] = {}
    for m in _ASCII.finditer(data):
        seen.setdefault(m.group().decode("ascii"), None)
        if len(seen) >= limit:
            return list(seen)
    for m in _UTF16.finditer(data):
        seen.setdefault(m.group().decode("utf-16-le"), None)
        if len(seen) >= limit:
            break
    return list(seen)


def pe_info(data: bytes) -> tuple[bool, str | None, list[str]]:
    """(is a PE, architecture, imports). Tolerates the damage memory dumps often have."""
    is_pe, arch, imports, _ = pe_details(data)
    return is_pe, arch, imports


def pe_details(data: bytes) -> tuple[bool, str | None, list[str], str | None]:
    """(is a PE, architecture, imports, imphash)."""
    if data[:2] != b"MZ":
        return False, None, [], None
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:  # noqa: BLE001 (any parse failure just means "no PE facts")
        return False, None, [], None
    arch = {0x14C: "x86", 0x8664: "x64"}.get(pe.FILE_HEADER.Machine)
    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = (entry.dll or b"?").decode("ascii", "replace").lower()
        for imp in entry.imports:
            name = (imp.name.decode("ascii", "replace") if imp.name
                    else f"ordinal_{imp.ordinal}")
            imports.append(f"{dll}!{name}")
    try:
        imphash = pe.get_imphash() or None
    except Exception:  # noqa: BLE001
        imphash = None
    return True, arch, imports, imphash


def analysis_path(case_root: Path, file_rel: str) -> Path:
    return Path(case_root) / ANALYSIS_DIR / (Path(file_rel).name + ".json")


def analyze_bytes(data: bytes, file_rel: str, pid: int, process: str, kind: str
                  ) -> FileAnalysis:
    is_pe, arch, imports, imphash = pe_details(data)
    return FileAnalysis(
        file=file_rel, pid=pid, process=process, kind=kind, size=len(data),
        sha256=hashlib.sha256(data).hexdigest(), md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(), is_pe=is_pe, arch=arch, imports=imports,
        imphash=imphash,
        strings=extract_strings(data),
        analyzed_at=datetime.now(UTC).isoformat(timespec="seconds"))


def read_extracted(case_root: Path, file_rel: str) -> bytes | None:
    """The full bytes of an extracted file, raw or quarantined (decoded in memory)."""
    from memtriage.dumps import read_dump
    from memtriage.quarantine import quarantine_path, read_quarantined
    data = read_dump(case_root, file_rel, limit=None)
    if data is not None:
        return data
    q = quarantine_path(case_root, file_rel)
    return read_quarantined(q) if q.is_file() else None


def save(case_root: Path, fa: FileAnalysis) -> Path:
    path = analysis_path(case_root, fa.file)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(fa)), encoding="utf-8")
    return path


def load_all(case_root: Path) -> list[FileAnalysis]:
    folder = Path(case_root) / ANALYSIS_DIR
    out = []
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            out.append(FileAnalysis(**{k: data.get(k) for k in FileAnalysis.__dataclass_fields__
                                       if k in data}))
        except (ValueError, TypeError, OSError):
            continue
    return out


def analyze_case_files(case_root: Path, snapshot, pids=None, ruleset=None
                       ) -> list[FileAnalysis]:
    """Analyze every extracted file (executables and regions) of ``pids`` (default: all
    processes with extracted files), YARA-scan it with ``ruleset`` if given, and save the
    results. Returns what was analyzed."""
    from memtriage.quarantine import extracted_files
    from memtriage.yarascan import scan
    done = []
    for pid in (pids if pids is not None else sorted(snapshot.processes)):
        exe_files = {e.dump_file for e in snapshot.executables_for(pid)}
        for rel, _start, process in extracted_files(snapshot, pid):
            data = read_extracted(case_root, rel)
            if data is None:
                continue
            kind = "executable" if rel in exe_files else "region"
            fa = analyze_bytes(data, rel, pid, process, kind)
            if ruleset is not None and ruleset.rules is not None:
                fa.yara = {"fingerprint": ruleset.fingerprint, "matches": scan(ruleset, data, rel)}
            previous = analysis_path(case_root, rel)
            if previous.exists():  # keep earlier Ghidra results for the same bytes
                try:
                    old = json.loads(previous.read_text(encoding="utf-8"))
                    if old.get("sha256") == fa.sha256:
                        fa.ghidra = old.get("ghidra")
                        fa.lookups = old.get("lookups")
                except (ValueError, OSError):
                    pass
            save(case_root, fa)
            done.append(fa)
    return done
