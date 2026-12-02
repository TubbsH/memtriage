"""Reading dumped memory regions safely, and formatting them as hex."""

from __future__ import annotations

import string
from pathlib import Path

HEX_PREVIEW_BYTES = 4096
_PRINTABLE = set(string.printable.encode()) - set(b"\t\n\r\x0b\x0c")


def read_dump(case_root: Path, rel: str | None, limit: int = HEX_PREVIEW_BYTES) -> bytes | None:
    """Read the start of a dumped region. Refuses any path outside ``case/dumps``, since
    the path comes from a case file that could have been tampered with."""
    if not rel:
        return None
    dumps = (Path(case_root) / "dumps").resolve()
    path = (Path(case_root) / rel).resolve()
    if dumps not in path.parents or not path.is_file():
        return None
    with path.open("rb") as fh:
        return fh.read(limit)


def region_bytes(case_root: Path, dump_file: str | None, hexdump: str | None,
                 limit: int = HEX_PREVIEW_BYTES) -> tuple[bytes | None, str | None]:
    """Best available bytes for a region and where they came from: ``"dump"`` (the raw
    file), ``"quarantine"`` (decoded in memory from the defanged copy) or
    ``"volatility"`` (the bytes Volatility printed)."""
    data = read_dump(case_root, dump_file, limit)
    if data is not None:
        return data, "dump"
    if dump_file:
        from memtriage.quarantine import QuarantineError, quarantine_path, read_quarantined
        qpath = quarantine_path(case_root, dump_file)
        if qpath.is_file():
            try:
                return read_quarantined(qpath, limit), "quarantine"
            except (QuarantineError, ValueError, OSError):
                pass
    if hexdump:
        try:
            return bytes.fromhex(hexdump.replace(" ", "")), "volatility"
        except ValueError:
            pass
    return None, None


def hex_lines(data: bytes, base: int = 0, width: int = 16) -> list[str]:
    """Classic hex dump lines: ``offset  hex bytes  ascii``."""
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if b in _PRINTABLE else "." for b in chunk)
        lines.append(f"{base + off:012x}  {hexpart:<{width * 3 - 1}}  {asc}")
    return lines
