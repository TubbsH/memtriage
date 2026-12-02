"""Quarantine for the malware memory memtriage extracts.

memtriage only reads and reports; quarantining is always the analyst's choice. It acts on
the files memtriage extracted into ``case/dumps/`` (process executables and injected
memory regions: malicious bytes now sitting on the analyst's disk), never on the machine the memory image came from.

A quarantined file is *defanged*, not encrypted: the bytes are XORed with a random key
stored in the file's header. That is enough to make them impossible to run by accident
and invisible to antivirus signatures (so the evidence is not deleted), while staying
fully recoverable. The SHA-256 of the original is recorded and checked on every restore.

File layout (``case/quarantine/<name>.mtq``)::

    MAGIC | header length (4 bytes, little-endian) | header JSON | XORed bytes

Every quarantine and restore is appended to ``case/quarantine/log.jsonl``.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

MAGIC = b"MEMTRIAGE-QUARANTINE\x00v1\x00"
SUFFIX = ".mtq"
QUARANTINE_DIR = "quarantine"


class QuarantineError(Exception):
    pass


@dataclass
class QuarantineEntry:
    original: str          # path relative to the case root, e.g. dumps/pid.1.vad....dmp
    quarantined: str       # e.g. quarantine/pid.1.vad....dmp.mtq
    sha256: str
    size: int
    pid: int | None = None
    process: str | None = None
    start: int | None = None
    reason: str | None = None
    quarantined_at: str | None = None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _xor(data: bytes, key: bytes) -> bytes:
    if not data:
        return b""
    reps = key * (len(data) // len(key) + 1)
    return (int.from_bytes(data, "little") ^ int.from_bytes(reps[:len(data)], "little")
            ).to_bytes(len(data), "little")


def quarantine_path(case_root: Path, original_rel: str) -> Path:
    return Path(case_root) / QUARANTINE_DIR / (Path(original_rel).name + SUFFIX)


def _inside(case_root: Path, rel: str, folder: str) -> Path:
    """Resolve ``rel`` and refuse anything outside ``case_root/folder``."""
    base = (Path(case_root) / folder).resolve()
    path = (Path(case_root) / rel).resolve()
    if base not in path.parents:
        raise QuarantineError(f"{rel} is outside {folder}/")
    return path


def _log(case_root: Path, action: str, entry: QuarantineEntry) -> None:
    log = Path(case_root) / QUARANTINE_DIR / "log.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"time": _now(), "action": action, **asdict(entry)}) + "\n")


def read_header(path: Path) -> tuple[dict, int]:
    """Return (header, payload offset) of a quarantined file."""
    with Path(path).open("rb") as fh:
        if fh.read(len(MAGIC)) != MAGIC:
            raise QuarantineError(f"{path} is not a memtriage quarantine file")
        size = int.from_bytes(fh.read(4), "little")
        header = json.loads(fh.read(size).decode("utf-8"))
    return header, len(MAGIC) + 4 + size


def read_quarantined(path: Path, limit: int | None = None) -> bytes:
    """Decode (the start of) a quarantined file in memory, without writing it out."""
    header, offset = read_header(path)
    key = bytes.fromhex(header["key"])
    with Path(path).open("rb") as fh:
        fh.seek(offset)
        data = fh.read(limit) if limit is not None else fh.read()
    return _xor(data, key)  # key repeats from offset 0, so a prefix decodes on its own


def quarantine_file(case_root: Path, original_rel: str, *, pid: int | None = None,
                    process: str | None = None, start: int | None = None,
                    reason: str | None = None) -> QuarantineEntry:
    """Defang one dumped file into ``case/quarantine/`` and remove the original.

    The original is only deleted after the quarantined copy has been read back and its
    SHA-256 matches."""
    src = _inside(case_root, original_rel, "dumps")
    if not src.is_file():
        raise QuarantineError(f"{original_rel} does not exist")
    data = src.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    key = secrets.token_bytes(16)
    entry = QuarantineEntry(
        original=Path(original_rel).as_posix(),
        quarantined=quarantine_path(case_root, original_rel).relative_to(case_root).as_posix(),
        sha256=digest, size=len(data), pid=pid, process=process, start=start,
        reason=reason, quarantined_at=_now())
    header = json.dumps({**asdict(entry), "key": key.hex()}).encode("utf-8")

    dst = Path(case_root) / entry.quarantined
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    tmp.write_bytes(MAGIC + len(header).to_bytes(4, "little") + header + _xor(data, key))
    if hashlib.sha256(read_quarantined(tmp)).hexdigest() != digest:
        tmp.unlink()
        raise QuarantineError(f"verification failed for {original_rel}; nothing changed")
    os.replace(tmp, dst)
    src.unlink()
    _log(case_root, "quarantine", entry)
    return entry


def restore_file(case_root: Path, quarantined_rel: str) -> QuarantineEntry:
    """Turn a quarantined file back into the original bytes in ``dumps/``."""
    qpath = _inside(case_root, quarantined_rel, QUARANTINE_DIR)
    header, _ = read_header(qpath)
    data = read_quarantined(qpath)
    if hashlib.sha256(data).hexdigest() != header["sha256"]:
        raise QuarantineError(f"{quarantined_rel} is damaged (SHA-256 mismatch); kept as is")
    dst = _inside(case_root, header["original"], "dumps")
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    qpath.unlink()
    entry = QuarantineEntry(**{k: header.get(k) for k in QuarantineEntry.__dataclass_fields__})
    _log(case_root, "restore", entry)
    return entry


def list_quarantine(case_root: Path) -> list[QuarantineEntry]:
    folder = Path(case_root) / QUARANTINE_DIR
    entries = []
    for path in sorted(folder.glob("*" + SUFFIX)):
        try:
            header, _ = read_header(path)
        except (QuarantineError, ValueError, OSError):
            continue
        entries.append(QuarantineEntry(
            **{k: header.get(k) for k in QuarantineEntry.__dataclass_fields__}))
    return entries


def is_quarantined(case_root: Path, original_rel: str | None) -> bool:
    return bool(original_rel) and quarantine_path(case_root, original_rel).is_file()


def read_log(case_root: Path) -> list[dict]:
    log = Path(case_root) / QUARANTINE_DIR / "log.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


# --- acting on findings ----------------------------------------------------------------

def extracted_files(snapshot, pid: int) -> list[tuple[str, int | None, str]]:
    """Every file memtriage extracted for a process: its executable (if extracted) and
    its injected regions, as (path relative to the case, address, process name)."""
    files = [(e.dump_file, e.base, e.process) for e in snapshot.executables_for(pid)
             if e.dump_file]
    files += [(r.dump_file, r.start, r.process) for r in snapshot.regions_for(pid)
              if r.dump_file]
    return files


def quarantine_process(case_root: Path, snapshot, pid: int, reason: str | None = None
                       ) -> list[QuarantineEntry]:
    """Quarantine every extracted file of one process that is still on disk raw."""
    done = []
    for rel, start, process in extracted_files(snapshot, pid):
        if (Path(case_root) / rel).is_file():
            done.append(quarantine_file(case_root, rel, pid=pid, process=process,
                                        start=start, reason=reason))
    return done


def restore_process(case_root: Path, snapshot, pid: int) -> list[QuarantineEntry]:
    done = []
    for rel, _, _ in extracted_files(snapshot, pid):
        if is_quarantined(case_root, rel):
            q = quarantine_path(case_root, rel).relative_to(case_root).as_posix()
            done.append(restore_file(case_root, q))
    return done


def _wipe_and_unlink(path: Path) -> None:
    """Overwrite with zeros, then delete, so ordinary undelete tools can't bring the
    malware back. (Not a guarantee on SSDs, which remap writes.)"""
    size = path.stat().st_size
    with path.open("r+b") as fh:
        chunk = b"\0" * min(size, 1 << 20) if size else b""
        written = 0
        while written < size:
            n = min(len(chunk), size - written)
            fh.write(chunk[:n])
            written += n
        fh.flush()
        os.fsync(fh.fileno())
    path.unlink()


def delete_file(case_root: Path, original_rel: str, *, pid: int | None = None,
                process: str | None = None, start: int | None = None,
                reason: str | None = None) -> QuarantineEntry:
    """Permanently delete an extracted file, raw or quarantined. Its fingerprint, size and
    origin stay in the log (and its analysis in case/analysis/), so the case still shows
    what was found; only the bytes are gone. Cannot be undone."""
    raw = _inside(case_root, original_rel, "dumps")
    qpath = quarantine_path(case_root, original_rel)
    if qpath.is_file():
        header, _ = read_header(qpath)
        digest, size, target = header["sha256"], int(header["size"]), qpath
        quarantined = qpath.relative_to(case_root).as_posix()
    elif raw.is_file():
        data = raw.read_bytes()
        digest, size, target, quarantined = hashlib.sha256(data).hexdigest(), len(data), raw, ""
    else:
        raise QuarantineError(f"{original_rel} is not on disk (already deleted?)")
    entry = QuarantineEntry(original=Path(original_rel).as_posix(), quarantined=quarantined,
                            sha256=digest, size=size, pid=pid, process=process, start=start,
                            reason=reason, quarantined_at=_now())
    _wipe_and_unlink(target)
    _log(case_root, "delete", entry)
    return entry


def delete_process(case_root: Path, snapshot, pid: int, reason: str | None = None
                   ) -> list[QuarantineEntry]:
    """Permanently delete every extracted file of one process, raw or quarantined."""
    done = []
    for rel, start, process in extracted_files(snapshot, pid):
        if (Path(case_root) / rel).is_file() or is_quarantined(case_root, rel):
            done.append(delete_file(case_root, rel, pid=pid, process=process, start=start,
                                    reason=reason))
    return done


def deleted_files(case_root: Path, pid: int | None = None) -> list[dict]:
    """Files deleted from this case (newest record per file), still absent from disk."""
    latest: dict[str, dict] = {}
    for e in read_log(case_root):
        if e.get("action") == "delete":
            latest[e["original"]] = e
    out = []
    for original, e in latest.items():
        if pid is not None and e.get("pid") != pid:
            continue
        if (Path(case_root) / original).exists() or is_quarantined(case_root, original):
            continue  # extracted again since
        out.append(e)
    return out


def dumped_regions(case_root: Path, snapshot, pid: int) -> tuple[int, int]:
    """(extracted files still on disk raw, files quarantined) for a process."""
    raw = quarantined = 0
    for rel, _, _ in extracted_files(snapshot, pid):
        if is_quarantined(case_root, rel):
            quarantined += 1
        elif (Path(case_root) / rel).is_file():
            raw += 1
    return raw, quarantined
