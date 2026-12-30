#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.

---

Register and configure the monospace font used for security-critical values.
"""

from pathlib import Path
from typing import Optional as O

from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

ATKINSON_MONO_FAMILIES = [
    'Atkinson Hyperlegible Mono',
    'DejaVu Sans Mono',
    'Noto Sans Mono',
    'monospace',
]
ATKINSON_MONO_QSS = (
    'font-family: "Atkinson Hyperlegible Mono", '
    '"DejaVu Sans Mono", '
    '"Noto Sans Mono", '
    'monospace;'
)
ATKINSON_MONO_HTML = (
    '&quot;Atkinson Hyperlegible Mono&quot;, '
    '&quot;DejaVu Sans Mono&quot;, '
    '&quot;Noto Sans Mono&quot;, '
    'monospace'
)
ATKINSON_MONO_FONT_FILE = (
    Path(__file__).resolve().parents[4]
    / 'assets'
    / 'fonts'
    / 'AtkinsonHyperlegibleMono-Regular.otf'
)
_application_fonts_registered = False


def register_application_fonts() -> bool:
    """Register TFC's bundled fonts with Qt for this application process."""
    global _application_fonts_registered

    if _application_fonts_registered:
        # noinspection unreachable-code
        return True

    # Qt can register a bundled font only after the GUI application exists.
    if QGuiApplication.instance() is None or not ATKINSON_MONO_FONT_FILE.is_file():
        return False

    # Register the font and confirm that Qt found the expected family.
    font_id = QFontDatabase.addApplicationFont(str(ATKINSON_MONO_FONT_FILE))
    if font_id < 0:
        return False

    _application_fonts_registered = (
        'Atkinson Hyperlegible Mono' in QFontDatabase.applicationFontFamilies(font_id)
    )
    return _application_fonts_registered


def atkinson_mono_font(point_size : O[int] = None,
                       *,
                       bold       : bool = False,
                       ) -> QFont:
    """Return the mono font stack used for short codes and key material."""
    register_application_fonts()

    font = QFont()
    font.setFamilies(ATKINSON_MONO_FAMILIES)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setFixedPitch(True)
    if point_size is not None:
        font.setPointSize(point_size)
    font.setBold(bold)
    return font


def atkinson_mono_qss(point_size : O[int] = None,
                      *,
                      bold       : bool = False,
                      ) -> str:
    """Return stylesheet font declarations for the Atkinson mono stack."""
    style = [ATKINSON_MONO_QSS]
    if point_size is not None:
        style.append(f'font-size: {point_size}pt;')
    if bold:
        style.append('font-weight: 700;')
    return ' '.join(style)
