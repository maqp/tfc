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

import json

from pathlib import Path
from typing import Optional as O

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QImage, QPainter, QPainterPath, QPixmap, QTextBlock, QTextCharFormat, QTextCursor, QTextDocument
from PySide6.QtWidgets import QLabel, QPushButton, QSizePolicy, QTextEdit, QVBoxLayout, QWidget

from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.utils.io import read_bounded_file
from src.gui.common.theme.colors import (
    ACCENT,
    ACCENT_HIGHLIGHT,
    accent_palette,
    BG_INPUT_FIELD,
    BUTTON_DROP_MENU,
    HELP_CODE_BACKGROUND,
    HELP_DESTINATION_COMPUTER,
    HELP_LOCAL_KEY,
    HELP_NETWORKED_COMPUTER,
    HELP_PROTECTION_KEY,
    HELP_SOURCE_COMPUTER,
    parse_hex_color,
    PLACEHOLDER_BACKGROUND,
    TEXT_CAUTION,
    TEXT_HEADER,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.widgets.icons import ONION_LOGO_PATH, tinted_pixmap
from src.gui.transmitter.help.inline_buttons import set_markdown_with_button_images
from src.gui.transmitter.statics import HELP_SECTION_SPACING_PATTERN, TRANSMITTER_GUI_SETTINGS_PATH, TRUST_LEVEL_COLORS


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                  GUI Settings Validation and Persistence                  │
# └───────────────────────────────────────────────────────────────────────────┘

def validated_accent_color(color: object, default: str) -> str:
    """Return a valid GUI accent color."""
    return parse_hex_color(color, default) or default


def saved_gui_accent_color(default: str = ACCENT) -> str:
    """Return the persisted GUI accent color."""
    try:
        data = json.loads(read_bounded_file(TRANSMITTER_GUI_SETTINGS_PATH, 16 * 1024).decode())
    except (OSError, ValueError, RecursionError):
        return default

    if not isinstance(data, dict):
        return default

    return validated_accent_color(data.get('accent_color'), default)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Help Button Presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

def round_help_button_stylesheet(object_name  : str,
                                 accent_color : O[str] = None,
                                 *,
                                 background   : str    = BG_INPUT_FIELD,
                                 ) -> str:
    """Return stylesheet for compact round help buttons."""
    accent, accent_highlight, _accent_muted = accent_palette(accent_color)
    return f'''
        QPushButton#{object_name} {{
            background: {background};
            border: 0;
            border-radius: 17px;
            color: {WHITE};
            font-size: 18px;
            font-weight: 700;
            padding: 0;
        }}
        QPushButton#{object_name}:hover {{
            background: {accent};
            color: {WHITE};
        }}
        QPushButton#{object_name}:pressed {{
            background: {accent_highlight};
            color: {WHITE};
        }}
    '''


def configure_round_help_button(button       : QPushButton,
                                object_name  : str,
                                accent_color : O[str] = None,
                                *,
                                background   : str    = BG_INPUT_FIELD,
                                ) -> None:
    """Apply shared styling and sizing to a compact help button."""
    button.setObjectName(object_name)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    button.setFixedSize(34, 34)
    button.setStyleSheet(round_help_button_stylesheet(object_name, accent_color, background=background))


def help_cutout_icon() -> QIcon:
    """Return a white circle icon with a menu-background question mark."""
    pixmap = QPixmap(24, 24)
    pixmap.fill(Qt.GlobalColor.transparent)

    # Paint the inverse-color badge directly so it stays crisp at toolbar size.
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(WHITE))
    painter.drawEllipse(QRectF(3, 3, 18, 18))

    font = QFont()
    font.setPointSize(14)
    font.setBold(False)
    painter.setPen(QColor(BUTTON_DROP_MENU))
    painter.setBrush(QColor(BUTTON_DROP_MENU))

    # Center the glyph by its drawn bounds instead of relying on font baselines.
    glyph = QPainterPath()
    glyph.addText(0, 0, font, '?')
    glyph_bounds = glyph.boundingRect()
    glyph.translate(QPointF(12, 12) - glyph_bounds.center())
    painter.drawPath(glyph)
    painter.end()
    return QIcon(pixmap)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Help Document Rendering                          │
# └───────────────────────────────────────────────────────────────────────────┘

def markdown_help_document_style() -> str:
    """Return CSS used by QTextDocument for rendered help Markdown."""
    return f'''
        body {{
            color: {TEXT_NORMAL};
            font-family: "Inter", "Noto Sans", "DejaVu Sans", sans-serif;
            font-size: 14px;
            line-height: 1.35;
        }}
        h1 {{
            color: {TEXT_CAUTION};
            font-size: 24px;
            font-weight: 800;
            margin-bottom: 8px;
        }}
        h2 {{
            color: {ACCENT_HIGHLIGHT};
            font-size: 18px;
            font-weight: 750;
            margin-top: 22px;
            margin-bottom: 8px;
        }}
        h3 {{
            color: {WHITE};
            font-size: 15px;
            font-weight: 750;
            margin-top: 16px;
            margin-bottom: 4px;
        }}
        p {{
            margin-top: 8px;
            margin-bottom: 16px;
        }}
        strong {{
            color: {WHITE};
            font-weight: 800;
        }}
        em {{
            color: {TEXT_HEADER};
        }}
        blockquote {{
            color: {TEXT_CAUTION};
            margin-left: 0;
            padding-left: 12px;
            border-left: 4px solid {TEXT_CAUTION};
        }}
        ul {{
            margin-top: 6px;
            margin-bottom: 16px;
        }}
        li {{
            margin-bottom: 6px;
        }}
        hr {{
            color: {PLACEHOLDER_BACKGROUND};
            background-color: {PLACEHOLDER_BACKGROUND};
        }}
        a {{
            color: {ACCENT_HIGHLIGHT};
            text-decoration: none;
        }}
    '''


def markdown_help_with_section_spacing(markdown_text: str) -> str:
    """Preserve intentional section gaps in rendered help Markdown.

    Markdown collapses every run of blank lines to one block separator. Help
    articles can use one or more blank lines when they need one additional
    visible line of breathing room between sections. Blank lines before
    indented Markdown are left intact so nested lists and continuations retain
    their structure.
    """
    return HELP_SECTION_SPACING_PATTERN.sub('\n\n&nbsp;\n\n', markdown_text)


def set_markdown_help(text_edit: QTextEdit, markdown_text: str) -> None:
    """Render help Markdown with shared typography, code shading, and term colors.

    Inline HTML spans support named colors and font sizes, for example
    `<span style="color: red; font-size: 22px;">WARNING</span>`.
    Automatic term colors take precedence over manually selected text colors.
    """
    document = text_edit.document()
    document.setDefaultStyleSheet(markdown_help_document_style())
    document.setDocumentMargin(16)
    document.setIndentWidth(24)
    set_markdown_with_button_images(text_edit, markdown_help_with_section_spacing(markdown_text))

    # Qt's Markdown parser marks inline and block code with the monospace family.
    code_format = QTextCharFormat()
    code_format.setBackground(QColor(HELP_CODE_BACKGROUND))
    block = document.begin()
    while block.isValid():
        iterator: QTextBlock.iterator = block.begin()
        while not iterator.atEnd():
            fragment = iterator.fragment()
            if 'monospace' in (fragment.charFormat().fontFamilies() or []):
                cursor = QTextCursor(document)
                cursor.setPosition(fragment.position())
                cursor.setPosition(fragment.position() + fragment.length(), QTextCursor.MoveMode.KeepAnchor)
                cursor.mergeCharFormat(code_format)
            iterator += 1
        block = block.next()

    # Match visible words after Markdown parsing so links and formatting remain intact.
    colored_strings = (
        ('Source Computer',      HELP_SOURCE_COMPUTER),
        ('Source VM',            HELP_SOURCE_COMPUTER),
        ('Source',               HELP_SOURCE_COMPUTER),
        ('Transmitter Program',  HELP_SOURCE_COMPUTER),
        ('Transmitter',          HELP_SOURCE_COMPUTER),

        ('Networker',            HELP_NETWORKED_COMPUTER),
        ('Networked Computer',   HELP_NETWORKED_COMPUTER),
        ('Networked VM',         HELP_NETWORKED_COMPUTER),
        ('Relay Program',        HELP_NETWORKED_COMPUTER),
        ('Relay',                HELP_NETWORKED_COMPUTER),

        ('Destination Computer', HELP_DESTINATION_COMPUTER),
        ('Destination VM',       HELP_DESTINATION_COMPUTER),
        ('Destination',          HELP_DESTINATION_COMPUTER),
        ('Receiver Program',     HELP_DESTINATION_COMPUTER),
        ('Receiver',             HELP_DESTINATION_COMPUTER),

        ('Local Key Protection Key', HELP_PROTECTION_KEY),
        ('Protection Key',           HELP_PROTECTION_KEY),
        ('Local Key',                HELP_LOCAL_KEY),

    )
    # Apply later entries first so earlier phrases win when matches overlap.
    for name, color in reversed(colored_strings):
        text_format = QTextCharFormat()
        text_format.setForeground(QColor(color))
        cursor = document.find(name, 0, QTextDocument.FindFlag.FindWholeWords)
        while not cursor.isNull():
            cursor.mergeCharFormat(text_format)
            cursor = document.find(name, cursor, QTextDocument.FindFlag.FindWholeWords)

    # Rebuild the final layout: Qt can retain zero-height paragraphs after formatting a reloaded document.
    document.markContentsDirty(0, document.characterCount())


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Shared Icon Rendering                           │
# └───────────────────────────────────────────────────────────────────────────┘

def _visible_image_bounds(image: QImage, alpha_threshold: int) -> O[tuple[int, int, int, int]]:
    """Return the inclusive bounds of pixels above the alpha threshold."""
    min_x, min_y = image.width(), image.height()
    max_x        = max_y = -1

    for y in range(image.height()):
        for x in range(image.width()):
            if image.pixelColor(x, y).alpha() > alpha_threshold:
                min_x = min(min_x, x)
                min_y = min(min_y, y)
                max_x = max(max_x, x)
                max_y = max(max_y, y)

    return None if max_x < 0 else (min_x, min_y, max_x, max_y)


def onion_menu_icon() -> QIcon:
    """Return an onion icon with the bulb visually centered in menu rows."""
    pixmap = QPixmap(str(ONION_LOGO_PATH))
    if pixmap.isNull():
        return QIcon(str(ONION_LOGO_PATH))

    # Crop transparent source padding before scaling so the onion bulb, rather
    # than the asset canvas, determines its apparent menu-row size.
    image  = pixmap.toImage()
    bounds = _visible_image_bounds(image, alpha_threshold=32)
    if bounds is None:
        return QIcon(pixmap)

    min_x, min_y, max_x, max_y = bounds
    cropped = QPixmap.fromImage(image.copy(min_x, min_y, max_x - min_x + 1, max_y - min_y + 1))
    scaled = cropped.scaled(22, 22, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)

    # Composite onto the standard icon canvas with the small optical offset
    # needed to align the bulb with neighboring menu glyphs.
    canvas = QPixmap(24, 24)
    canvas.fill(Qt.GlobalColor.transparent)
    painter = QPainter(canvas)
    painter.drawPixmap(6, 1, scaled)
    painter.end()
    return QIcon(canvas)


def tinted_image_icon(icon_path: Path, color: str) -> QIcon:
    """Return an icon tinted to a solid color."""
    pixmap = QPixmap(str(icon_path))
    if pixmap.isNull():
        return QIcon(str(icon_path))
    return QIcon(tinted_pixmap(pixmap, color))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                    Trust and Fingerprint Presentation                     │
# └───────────────────────────────────────────────────────────────────────────┘

def trust_level_color(trust_level: TrustLevel) -> str:
    """Return the display color for a trust level."""
    return TRUST_LEVEL_COLORS[trust_level]


def fingerprint_column(label_text: str, fingerprint_widget: QWidget) -> QWidget:
    """Return one centered fingerprint column."""
    # Let paired columns divide available width evenly while their contents
    # retain the compact height required by verification dialogs.
    column = QWidget()
    column.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
    layout = QVBoxLayout(column)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(6)

    label = QLabel(label_text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    label.setWordWrap(True)
    label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
    layout.addWidget(label)

    layout.addWidget(fingerprint_widget)
    return column
