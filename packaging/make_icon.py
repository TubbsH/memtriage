"""Draw the memtriage icon with Qt and write a multi-size .ico (PNG entries).

Run once after changing the design:  python packaging/make_icon.py
Output: src/memtriage/gui/memtriage.ico (app window and .exe) and docs/icon.png.
"""

import os
import struct
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPen

SIZES = [16, 24, 32, 48, 64, 128, 256]
OUT = Path(__file__).resolve().parent.parent / "src" / "memtriage" / "gui" / "memtriage.ico"


def draw(size: int) -> QImage:
    img = QImage(size, size, QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = size / 256.0

    # dark rounded tile
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#1b2230"))
    p.drawRoundedRect(QRectF(8 * s, 8 * s, 240 * s, 240 * s), 48 * s, 48 * s)

    # memory chip with pins
    chip = QRectF(64 * s, 64 * s, 128 * s, 128 * s)
    pin = QColor("#9aa7b8")
    p.setBrush(pin)
    for i in range(4):
        off = (82 + i * 31) * s
        w, h = 14 * s, 26 * s
        p.drawRoundedRect(QRectF(off - w / 2, 40 * s, w, h), 3 * s, 3 * s)        # top
        p.drawRoundedRect(QRectF(off - w / 2, 190 * s, w, h), 3 * s, 3 * s)       # bottom
        p.drawRoundedRect(QRectF(40 * s, off - w / 2, h, w), 3 * s, 3 * s)        # left
        p.drawRoundedRect(QRectF(190 * s, off - w / 2, h, w), 3 * s, 3 * s)       # right
    p.setBrush(QColor("#e8edf3"))
    p.drawRoundedRect(chip, 16 * s, 16 * s)

    # ranked bars on the chip (the triage list), worst first in red
    bars = [("#d64545", 92), ("#e0812a", 70), ("#c9a227", 50)]
    for i, (color, width) in enumerate(bars):
        p.setBrush(QColor(color))
        y = (88 + i * 30) * s
        p.drawRoundedRect(QRectF(84 * s, y, width * s, 18 * s), 6 * s, 6 * s)

    # outline for small sizes so the tile reads on light taskbars
    if size <= 32:
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor("#0d1118"), max(1.0, 4 * s)))
        p.drawRoundedRect(QRectF(8 * s, 8 * s, 240 * s, 240 * s), 48 * s, 48 * s)
    p.end()
    return img


def png_bytes(img: QImage) -> bytes:
    data = QByteArray()
    buf = QBuffer(data)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "PNG")
    return bytes(data)


def write_ico(path: Path) -> None:
    images = [png_bytes(draw(n)) for n in SIZES]
    header = struct.pack("<HHH", 0, 1, len(SIZES))
    offset = 6 + 16 * len(SIZES)
    entries, blobs = b"", b""
    for n, blob in zip(SIZES, images, strict=True):
        dim = 0 if n >= 256 else n  # 0 means 256 in the ICO format
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
        blobs += blob
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + entries + blobs)


if __name__ == "__main__":
    app = QGuiApplication(sys.argv[:1])
    write_ico(OUT)
    draw(256).save(str(OUT.parents[3] / "docs" / "icon.png"))
    print(f"wrote {OUT}")
