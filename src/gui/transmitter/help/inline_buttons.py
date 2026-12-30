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

import re

from html import escape, unescape
from math import isfinite
from typing import Optional as O

from PySide6.QtCore import QPoint, QRectF, Qt, QUrl
from PySide6.QtGui import QColor, QFontMetrics, QImage, QPainter, QRegion, QTextBlock, QTextCursor, QTextDocument, QTextFormat
from PySide6.QtWidgets import QPushButton, QTextEdit, QWidget

from src.gui.common.theme.colors import BG_INPUT_FIELD, CONTROL_BORDER, TEXT_NORMAL
from src.gui.common.theme.fonts import atkinson_mono_font
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle, PrimaryButton


def _keycap_image(text: str) -> QImage:
    """Draw a padded keyboard key at twice its displayed resolution."""
    font = atkinson_mono_font()
    font.setPixelSize(13)
    metrics = QFontMetrics(font)
    width   = max(22, metrics.horizontalAdvance(text) + 14)
    height  = metrics.height() + 8

    image = QImage(width * 2, height * 2, QImage.Format.Format_ARGB32_Premultiplied)
    image.setDevicePixelRatio(2)
    image.fill(Qt.GlobalColor.transparent)

    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)
    painter.setBrush(QColor(BG_INPUT_FIELD))
    painter.setPen(QColor(CONTROL_BORDER))
    painter.drawRoundedRect(QRectF(0.5, 0.5, width - 1, height - 1), 4, 4)
    painter.setFont(font)
    painter.setPen(QColor(TEXT_NORMAL))
    painter.drawText(QRectF(0, 0, width, height), Qt.AlignmentFlag.AlignCenter, text)
    painter.end()
    return image


def _button_image(
        text_edit : QTextEdit,
        text      : str,
        theme     : str,
        *,
        font_size : O[int] = None,
        ) -> QImage:
    """Render a themed TFC button with compact padding and an optional font size."""
    button: QPushButton
    if theme == 'primary':
        button = PrimaryButton(text)
        button.setParent(text_edit)
    else:
        style  = ButtonStyle.DESTRUCTIVE if theme == 'danger' else ButtonStyle.STANDARD
        button = ActionButton(text, style, parent=text_edit)

    # Render an enabled example without exposing a live control or taking focus.
    button.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    button.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    # Use quarter padding and release the full-size button's minimum height for inline text.
    button_style = 'padding: 1px 3.5px; min-height: 0;'
    if font_size is not None:
        button_style += f' font-size: {font_size}px;'
    button.setStyleSheet(button_style)
    button.ensurePolished()
    button.resize(button.sizeHint())

    image = QImage(button.width() * 2, button.height() * 2, QImage.Format.Format_ARGB32_Premultiplied)
    image.setDevicePixelRatio(2)
    image.fill(Qt.GlobalColor.transparent)

    painter = QPainter(image)
    button.render(painter, QPoint(), QRegion(), QWidget.RenderFlag.DrawChildren)
    painter.end()
    button.hide()
    button.deleteLater()
    return image


def _set_markdown_with_empty_alt_images(text_edit: QTextEdit, markdown_text: str) -> None:
    """Keep images with empty alt text that Qt's Markdown parser otherwise drops."""
    placeholder = 'tfc-help-empty-alt'
    while placeholder in markdown_text:
        placeholder += '-'

    image_markup = f'![{placeholder}]('
    # An odd number of backslashes escapes the exclamation mark instead of starting an image.
    markdown_text = re.sub(r'(?<!\\)(?P<escapes>(?:\\\\)*)' + re.escape('![]('),
                           rf'\g<escapes>{image_markup}', markdown_text)
    text_edit.setMarkdown(markdown_text)

    document = text_edit.document()
    block    = document.begin()
    while block.isValid():
        iterator: QTextBlock.iterator = block.begin()
        while not iterator.atEnd():
            fragment = iterator.fragment()
            image    = fragment.charFormat().toImageFormat()
            if image.isValid() and image.stringProperty(QTextFormat.Property.ImageAltText) == placeholder:
                image.setProperty(QTextFormat.Property.ImageAltText, '')
                cursor = QTextCursor(document)
                cursor.setPosition(fragment.position())
                cursor.setPosition(fragment.position() + fragment.length(), QTextCursor.MoveMode.KeepAnchor)
                cursor.setCharFormat(image)
            iterator += 1
        block = block.next()

    # Restore literal Markdown in code examples.
    cursor = document.find(image_markup)
    while not cursor.isNull():
        cursor.insertText('![](')
        cursor = document.find(image_markup, cursor)


def set_markdown_with_button_images(text_edit: QTextEdit, markdown_text: str) -> None:
    """Render kbd and btn tags as inline images while preserving literal examples."""
    document = text_edit.document()

    parts   : list[str]                     = []
    buttons : list[tuple[str, str, QImage]] = []

    tag_pattern = (r'<kbd>(?P<key>[^<>\r\n]*)</kbd>'
                   r"""|<btn(?P<attributes>(?:\s+\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'<>]+))*)\s*>"""
                   r'(?P<button>[^<>\r\n]*)</btn>')
    previous_end = 0
    for match in re.finditer(tag_pattern, markdown_text, re.IGNORECASE):
        parts.append(markdown_text[previous_end:match.start()])
        previous_end = match.end()

        scale = 1.0
        if match.group('key') is not None:
            text  = unescape(match.group('key'))
            image = _keycap_image(text)
        else:
            attributes: dict[str, str] = {}
            for name, value in re.findall(r'''(\w+)\s*=\s*("[^"]*"|'[^']*'|[^\s"'<>]+)''',
                                          match.group('attributes')):
                attributes[name.lower()] = value.strip("\"'")

            theme = attributes.get('class') or 'neutralAction'
            if theme not in ('danger', 'primary', 'neutralAction'):
                parts.append(match.group())
                continue

            try:
                scale = float(attributes.get('scale', '1'))
            except ValueError:
                parts.append(match.group())
                continue
            if not isfinite(scale) or scale <= 0:
                parts.append(match.group())
                continue

            font_size: O[int] = None
            if 'fontsize' in attributes:
                font_size_match = re.fullmatch(r'([1-9][0-9]*)(?:px)?', attributes['fontsize'], re.IGNORECASE)
                if font_size_match is None:
                    parts.append(match.group())
                    continue
                font_size = int(font_size_match.group(1))

            text  = unescape(match.group('button'))
            image = _button_image(text_edit, text, theme, font_size=font_size)

        scaled_width  = image.width()  * scale / 2
        scaled_height = image.height() * scale / 2
        if not isfinite(scaled_width) or not isfinite(scaled_height):
            parts.append(match.group())
            continue

        url    = QUrl(f'tfc-help-button:{len(buttons)}')
        width  = max(1, round(scaled_width))
        height = max(1, round(scaled_height))
        markup = (f'<img src="{url.toString()}" alt="{escape(text)}" '
                  f'width="{width}" height="{height}" style="vertical-align:middle;" />')
        parts.append(markup)
        buttons.append((markup, match.group(), image))

    parts.append(markdown_text[previous_end:])
    _set_markdown_with_empty_alt_images(text_edit, ''.join(parts))

    # Markdown clears document resources, so install the button images after parsing.
    for index, (markup, original, image) in enumerate(buttons):
        document.addResource(QTextDocument.ResourceType.ImageResource, QUrl(f'tfc-help-button:{index}'), image)

        # Markdown renders image tags literally inside code; restore the author's original tags there.
        cursor = document.find(markup)
        while not cursor.isNull():
            cursor.insertText(original)
            cursor = document.find(markup, cursor)

    if buttons:
        document.markContentsDirty(0, document.characterCount())
