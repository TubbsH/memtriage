"""PDF output for the case report, through Qt (needs the [gui] extra).

QTextDocument renders the report's HTML (tables and simple CSS by design) onto A4 pages
with QPdfWriter, so no browser or extra PDF library is needed.
"""

from __future__ import annotations

import os
from pathlib import Path


def html_to_pdf(html_text: str, out: Path) -> Path:
    if not _has_app():  # CLI use: render without a display
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QMarginsF, QSizeF
    from PySide6.QtGui import QGuiApplication, QPageLayout, QPageSize, QPdfWriter, QTextDocument

    app = QGuiApplication.instance() or QGuiApplication(["memtriage"])  # noqa: F841
    writer = QPdfWriter(str(out))
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(15, 15, 15, 15), QPageLayout.Unit.Millimeter)
    writer.setResolution(96)
    writer.setTitle("memtriage case report")
    writer.setCreator("memtriage")

    doc = QTextDocument()
    doc.setHtml(html_text)
    rect = writer.pageLayout().paintRectPixels(writer.resolution())
    doc.setPageSize(QSizeF(rect.width(), rect.height()))
    doc.print_(writer)
    return Path(out)


def _has_app() -> bool:
    try:
        from PySide6.QtGui import QGuiApplication
    except ImportError:
        return False
    return QGuiApplication.instance() is not None
