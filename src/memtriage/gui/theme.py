"""Colors and small widget helpers shared across the app."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase
from PySide6.QtWidgets import QLabel

# Mid-tone colors that read on both the light and dark Windows themes.
SEVERITY_COLORS = {
    "critical": "#d64545",
    "high": "#e0812a",
    "medium": "#c9a227",
    "low": "#4a86c5",
    "none": "#8a939e",
}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "none"]


def severity_color(sev: str) -> QColor:
    return QColor(SEVERITY_COLORS.get(sev, SEVERITY_COLORS["none"]))


_MONO_FAMILIES = ["Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Menlo", "Courier New"]


def mono_font(point_size: int | None = None) -> QFont:
    """A real fixed-width font, so hex dumps line up. Qt's "system fixed font" is not
    always monospace, so name the usual ones explicitly."""
    available = set(QFontDatabase.families())
    family = next((f for f in _MONO_FAMILIES if f in available), None)
    if family:
        font = QFont(family)
    else:
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setFixedPitch(True)
    if point_size:
        font.setPointSize(point_size)
    return font


def plain_label(text: str = "", *, mono: bool = False, wrap: bool = True,
                selectable: bool = True) -> QLabel:
    """A QLabel that never interprets HTML.

    QLabel guesses rich text by default, and process names and command lines come from a
    memory image the attacker controlled; this must be used for any such text."""
    label = QLabel()
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setText(text)
    label.setWordWrap(wrap)
    if selectable:
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if mono:
        label.setFont(mono_font())
    return label


def badge_style(sev: str) -> str:
    color = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["none"])
    return (f"QLabel {{ color: {color}; border: 1px solid {color}; border-radius: 9px;"
            f" padding: 1px 8px; font-weight: 600; }}")
