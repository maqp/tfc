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
"""

from functools import lru_cache
from pathlib import Path
from typing import Optional as O

from PySide6.QtCore import QRect, Qt
from PySide6.QtGui import QColor, QFont, QGuiApplication, QIcon, QImage, QPainter, QPainterPath, QPen, QPixmap

from src.gui.common.theme.colors import TEXT_NORMAL


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

PROJECT_ROOT     = Path(__file__).resolve().parents[4]
ICON_ASSETS_PATH = PROJECT_ROOT / 'assets' / 'icons'
TFC_LOGO_PATH    = ICON_ASSETS_PATH / 'tfc_logo.png'
ONION_LOGO_PATH  = ICON_ASSETS_PATH / 'onion.png'

LAUNCHER_ICON_PATHS = (PROJECT_ROOT / 'assets' / 'tfc.png',
                      Path('/usr/share/pixmaps/tfc.png'))

DESKTOP_ENTRIES_PATH = Path('/usr/share/applications')

LOCK_ICON_PATH            = ICON_ASSETS_PATH / 'lock.png'
DIODE_ICON_PATH           = ICON_ASSETS_PATH / 'diode.png'
LINK_ICON_PATH            = ICON_ASSETS_PATH / 'link.png'
EMOJI_BROWSER_ICON_PATH   = ICON_ASSETS_PATH / 'emoji_browser.png'
TRAFFIC_MASKING_ICON_PATH = ICON_ASSETS_PATH / 'traffic_masking.png'


def application_icon() -> QIcon:
    """Load the launcher logo from a checkout or its installed location."""
    for path in LAUNCHER_ICON_PATHS:
        icon = QIcon(str(path))
        if not icon.isNull():
            return icon
    return QIcon.fromTheme('tfc')


def configure_application_identity(app                        : QGuiApplication,
                                   desktop_file_name          : str,
                                   fallback_desktop_file_name : O[str] = None,
                                   ) -> None:
    """Associate native windows with their launcher and share its icon with dialogs."""
    if (fallback_desktop_file_name is not None
            and not (DESKTOP_ENTRIES_PATH / f'{desktop_file_name}.desktop').is_file()
            and (DESKTOP_ENTRIES_PATH / f'{fallback_desktop_file_name}.desktop').is_file()):
        desktop_file_name = fallback_desktop_file_name

    # X11 uses the application name as WM_CLASS; Wayland uses the desktop file name.
    app.setApplicationName(desktop_file_name)
    app.setDesktopFileName(desktop_file_name)
    app.setWindowIcon(application_icon())


def text_icon(symbol: str, *, point_size: int = 17, y_offset: int = 0) -> QIcon:
    """Return a compact icon rendered from a text symbol."""
    # Render menu glyphs on a transparent canvas so both programs share font metrics and theme color.
    pixmap = QPixmap(24, 24)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    font = QFont()
    font.setPointSize(point_size)
    font.setBold(True)
    painter.setFont(font)
    painter.setPen(QColor(TEXT_NORMAL))
    painter.drawText(pixmap.rect().adjusted(0, y_offset, 0, y_offset), Qt.AlignmentFlag.AlignCenter, symbol)
    painter.end()
    return QIcon(pixmap)


def tinted_pixmap(pixmap: QPixmap, color: str) -> QPixmap:
    """Return a copy of a pixmap where non-transparent pixels are tinted to color."""
    tinted = QPixmap(pixmap.size())
    tinted.fill(Qt.GlobalColor.transparent)

    # Copy the source alpha into a fresh canvas, then fill only its opaque area.
    painter = QPainter(tinted)
    painter.drawPixmap(0, 0, pixmap)
    painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceIn)
    painter.fillRect(tinted.rect(), QColor(color))
    painter.end()
    return tinted


def key_icon() -> QIcon:
    """Return a centered key icon for compact header buttons."""
    # Create a transparent icon canvas with a smooth two-pixel outline.
    pixmap = QPixmap(24, 24)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(TEXT_NORMAL))
    pen.setWidth(2)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    # Draw the key ring, shaft, and two teeth.
    painter.drawEllipse(4, 8, 7, 7)
    painter.drawLine(11, 12, 20, 12)
    painter.drawLine(16, 12, 16, 16)
    painter.drawLine(19, 12, 19, 15)
    painter.end()

    return QIcon(pixmap)


@lru_cache(maxsize=1)
def pin_icon() -> QIcon:
    """Return a monochrome pushpin without relying on a color emoji font."""
    pixmap = QPixmap(24, 24)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(TEXT_NORMAL))
    pen.setWidthF(1.5)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    # Tilt the head and needle together to resemble the familiar pushpin symbol.
    painter.translate(12, 12)
    painter.rotate(45)
    painter.translate(-12, -12)
    head = QPainterPath()
    head.moveTo(8, 3)
    for x, y in ((16, 3), (16, 5), (14, 5), (14, 11), (17, 14),
                 (7, 14), (10, 11), (10, 5), (8, 5)):
        head.lineTo(x, y)
    head.closeSubpath()
    painter.drawPath(head)
    painter.drawLine(12, 14, 12, 21)
    painter.end()
    return QIcon(pixmap)


@lru_cache(maxsize=None)
def alpha_cropped_icon(icon_path: Path, alpha_threshold: int = 32) -> QIcon:
    """Return an icon cropped to visible alpha so soft-glow assets do not render too small."""
    pixmap = QPixmap(str(icon_path))
    if pixmap.isNull():
        return QIcon(str(icon_path))

    image  = pixmap.toImage()
    bounds = _visible_alpha_bounds(image, alpha_threshold)
    if bounds is None:
        return QIcon(pixmap)

    cropped = image.copy(bounds)
    return QIcon(QPixmap.fromImage(cropped))


def _visible_alpha_bounds(image           : QImage,
                          alpha_threshold : int,
                          ) -> O[QRect]:
    """Return the smallest bounds containing pixels above the alpha threshold."""
    min_x, min_y = image.width(), image.height()
    max_x = max_y = -1

    # Find the outermost visible pixels while ignoring the asset's soft glow.
    for y in range(image.height()):
        for x in range(image.width()):
            if image.pixelColor(x, y).alpha() > alpha_threshold:
                min_x = min(min_x, x)
                min_y = min(min_y, y)
                max_x = max(max_x, x)
                max_y = max(max_y, y)

    if max_x < 0:
        return None

    return QRect(min_x, min_y,
                 max_x - min_x + 1, max_y - min_y + 1)


def diode_icon() -> QIcon:
    """Return the diode icon cropped to its visible symbol."""
    return alpha_cropped_icon(DIODE_ICON_PATH)


def link_icon() -> QIcon:
    """Return the link icon cropped to its visible symbol."""
    return alpha_cropped_icon(LINK_ICON_PATH)


def emoji_browser_icon() -> QIcon:
    """Load the emoji browser image for the composer button."""
    return QIcon(str(EMOJI_BROWSER_ICON_PATH))


def traffic_masking_icon() -> QIcon:
    """Return the traffic-masking icon cropped to its visible symbol."""
    return alpha_cropped_icon(TRAFFIC_MASKING_ICON_PATH)
