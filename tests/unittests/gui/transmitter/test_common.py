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
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import QCoreApplication, QEvent, QSize, Qt
from PySide6.QtGui import QColor, QImage
from PySide6.QtWidgets import QApplication, QLabel, QLayoutItem, QPushButton, QSizePolicy, QTextBrowser, QVBoxLayout, QWidget

from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.statics import DataDir
from src.gui.common.theme.colors import (
    accent_palette,
    BG_INPUT_FIELD,
    BUTTON_DROP_MENU,
    HELP_CODE_BACKGROUND,
    HELP_DESTINATION_COMPUTER,
    HELP_LOCAL_KEY,
    HELP_NETWORKED_COMPUTER,
    HELP_PROTECTION_KEY,
    HELP_SOURCE_COMPUTER,
    WHITE,
)
from src.gui.transmitter.common import (
    configure_round_help_button,
    fingerprint_column,
    help_cutout_icon,
    markdown_help_document_style,
    markdown_help_with_section_spacing,
    onion_menu_icon,
    round_help_button_stylesheet,
    saved_gui_accent_color,
    set_markdown_help,
    tinted_image_icon,
    TRANSMITTER_GUI_SETTINGS_PATH,
    trust_level_color,
    validated_accent_color,
)
from src.gui.transmitter.statics import TRUST_LEVEL_COLORS


class TestTransmitterCommon(unittest.TestCase):
    """Verify reusable presentation with real documents, images, controls and persistence input."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for pixmaps and widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own all widgets and disposable file inputs explicitly."""
        self.owner = QWidget()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def tearDown(self) -> None:
        """Delete parent-owned controls deterministically."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_help_buttons_keep_independent_accent_and_object_name(self) -> None:
        """Configure actual round help controls without applying one owner's accent to another."""
        for name, accent in (('aliceHelp', '#5798e8'), ('bobHelp', '#b77cda'), ('defaultHelp', None)):
            with self.subTest(name=name):
                button = QPushButton('?', self.owner)
                configure_round_help_button(button, name, accent)
                self.assertEqual(button.objectName(), name)
                self.assertEqual(button.size(), QSize(34, 34))
                self.assertEqual(button.cursor().shape(), Qt.CursorShape.PointingHandCursor)
                self.assertEqual(button.styleSheet(), round_help_button_stylesheet(name, accent))
                normal, highlight, _muted = accent_palette(accent)
                self.assertIn(f'QPushButton#{name}:hover', button.styleSheet())
                self.assertIn(f'background: {normal}', button.styleSheet())
                self.assertIn(f'background: {highlight}', button.styleSheet())
                self.assertIn(f'background: {BG_INPUT_FIELD}', button.styleSheet())

    def test_help_badge_has_transparent_edges_white_circle_and_cutout_glyph(self) -> None:
        """Render an actual badge with visible menu-colored glyph pixels inside its white circle."""
        image = help_cutout_icon().pixmap(24, 24).toImage()
        self.assertEqual(image.size(), QSize(24, 24))
        self.assertEqual(image.pixelColor(0, 0).alpha(), 0)
        colors = {image.pixelColor(x, y).name() for y in range(5, 19) for x in range(5, 19)
                  if image.pixelColor(x, y).alpha() == 255}
        self.assertIn(QColor(WHITE).name(), colors)
        self.assertIn(QColor(BUTTON_DROP_MENU).name(), colors)

    def test_onion_icon_crops_thresholded_pixels_and_preserves_optical_offset(self) -> None:
        """Ignore low-alpha padding and center the visible source in the standard menu canvas."""
        image = QImage(10, 8, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        image.setPixelColor(0, 0, QColor(255, 0, 0, 32))
        for y in range(2, 6):
            for x in range(3, 7):
                image.setPixelColor(x, y, QColor(0, 255, 0, 255))
        source = self.root / 'onion.png'
        self.assertTrue(image.save(str(source)))
        with patch('src.gui.transmitter.common.ONION_LOGO_PATH', source):
            icon = onion_menu_icon()
        rendered = icon.pixmap(24, 24).toImage()
        self.assertEqual(rendered.size(), QSize(24, 24))
        self.assertEqual(rendered.pixelColor(5, 5).alpha(), 0)
        self.assertEqual(rendered.pixelColor(6, 1), QColor(0, 255, 0, 255))
        self.assertEqual(rendered.pixelColor(23, 20), QColor(0, 255, 0, 255))
        self.assertEqual(rendered.pixelColor(6, 23).alpha(), 0)

    def test_onion_and_tinted_icons_handle_missing_or_transparent_files(self) -> None:
        """Missing assets remain empty; a transparent source is preserved without invented bounds."""
        missing = self.root / 'missing.png'
        with patch('src.gui.transmitter.common.ONION_LOGO_PATH', missing):
            self.assertTrue(onion_menu_icon().isNull())
        self.assertTrue(tinted_image_icon(missing, '#5798e8').isNull())
        transparent = QImage(7, 5, QImage.Format.Format_ARGB32)
        transparent.fill(Qt.GlobalColor.transparent)
        source = self.root / 'transparent.png'
        self.assertTrue(transparent.save(str(source)))
        with patch('src.gui.transmitter.common.ONION_LOGO_PATH', source):
            image = onion_menu_icon().pixmap(7, 5).toImage()
        self.assertEqual(image.size(), QSize(7, 5))
        self.assertEqual(image.pixelColor(3, 2).alpha(), 0)

    def test_tint_replaces_rgb_and_preserves_alpha(self) -> None:
        """Real source opacity survives solid recoloring without modifying the source file."""
        image = QImage(2, 1, QImage.Format.Format_ARGB32)
        image.setPixelColor(0, 0, QColor(255, 0, 0, 255))
        image.setPixelColor(1, 0, QColor(0, 255, 0, 96))
        source = self.root / 'icon.png'
        self.assertTrue(image.save(str(source)))
        rendered = tinted_image_icon(source, '#5798e8').pixmap(2, 1).toImage()
        self.assertEqual(rendered.pixelColor(0, 0), QColor('#5798e8'))
        self.assertEqual(rendered.pixelColor(1, 0).alpha(), 96)
        self.assertEqual(QImage(str(source)).pixelColor(0, 0), QColor(255, 0, 0, 255))

    def test_fingerprint_columns_keep_literal_labels_and_exact_widget_identity(self) -> None:
        """Separate columns own the exact fingerprint widget supplied for each identity."""
        fingerprints = (QLabel('Alice fingerprint'), QLabel('Bob fingerprint'))
        for name, fingerprint in zip(('<b>Alice</b>', 'Bob'), fingerprints):
            column = fingerprint_column(name, fingerprint)
            column.setParent(self.owner)
            layout = column.layout()
            self.assertIsInstance(layout, QVBoxLayout)
            self.assertEqual(layout.count(), 2)
            label_item = layout.itemAt(0)
            fingerprint_item = layout.itemAt(1)
            self.assertIsInstance(label_item, QLayoutItem)
            self.assertIsInstance(fingerprint_item, QLayoutItem)
            label = label_item.widget()
            self.assertIsInstance(label, QLabel)
            self.assertEqual(label.text(), name)
            self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
            self.assertTrue(label.wordWrap())
            self.assertEqual(label.alignment(), Qt.AlignmentFlag.AlignCenter)
            self.assertIs(fingerprint_item.widget(), fingerprint)
            self.assertIs(fingerprint.parentWidget(), column)
            self.assertEqual(column.sizePolicy().horizontalPolicy(), QSizePolicy.Policy.Expanding)
            self.assertEqual(column.sizePolicy().verticalPolicy(), QSizePolicy.Policy.Fixed)
        self.assertIsNot(fingerprints[0].parentWidget(), fingerprints[1].parentWidget())

    def test_help_markdown_spacing_preserves_nested_structure(self) -> None:
        """Collapse blank-line runs to one visible gap while retaining soft breaks and nested Markdown."""
        for source, expected in (
                ('First\n\nSecond', 'First\n\n&nbsp;\n\nSecond'),
                ('First\n\n\nSecond', 'First\n\n&nbsp;\n\nSecond'),
                ('First\n \n\t\nSecond', 'First\n\n&nbsp;\n\nSecond'),
                ('First\nSecond', 'First\nSecond'),
                ('1. Parent\n\n    * Nested', '1. Parent\n\n    * Nested'),
                ('First\n\n', 'First\n\n')):
            with self.subTest(source=source):
                self.assertEqual(markdown_help_with_section_spacing(source), expected)

    def test_markdown_renderer_applies_shared_typography_margin_and_visible_gap(self) -> None:
        """Render real help paragraphs and preserve document spacing alongside nested list text."""
        browser = QTextBrowser(self.owner)
        source = '# Heading\n\nFirst paragraph\n\nSecond paragraph\n\n1. Parent\n\n    * Nested'
        set_markdown_help(browser, source)
        document = browser.document()
        self.assertEqual(document.documentMargin(), 16)
        self.assertEqual(document.defaultStyleSheet(), markdown_help_document_style())
        text = document.toPlainText()
        self.assertIn('Heading', text)
        self.assertIn('First paragraph\n \nSecond paragraph', text)
        self.assertIn('Parent', text)
        self.assertIn('Nested', text)
        self.assertEqual(document.firstBlock().blockFormat().headingLevel(), 1)

    def test_markdown_renderer_shades_inline_and_block_code_only(self) -> None:
        """Shade both code forms while leaving ordinary help text without a background."""
        browser = QTextBrowser(self.owner)
        set_markdown_help(browser, 'Ordinary text and `inline code`\n\n```\nblock code\n```')
        document = browser.document()
        for text in ('inline code', 'block code'):
            with self.subTest(text=text):
                cursor = document.find(text)
                self.assertFalse(cursor.isNull())
                self.assertIn('monospace', cursor.charFormat().fontFamilies())
                self.assertEqual(cursor.charFormat().background().color(), QColor(HELP_CODE_BACKGROUND))
        ordinary = document.find('Ordinary text')
        self.assertFalse(ordinary.isNull())
        self.assertEqual(ordinary.charFormat().background().style(), Qt.BrushStyle.NoBrush)

    def test_markdown_renderer_colors_whole_terms_and_preserves_links_and_emphasis(self) -> None:
        """Apply theme colors to recognized terms while keeping other Markdown formatting."""
        browser = QTextBrowser(self.owner)
        set_markdown_help(browser,
                          '<span style="color: red;">Source Computer</span> and **Receiver** and '
                          '[Relay](https://example.com/relay) and Local Key and Local Key Protection Key. '
                          'Sourcecraft and Source Computer.')
        document = browser.document()
        for term, color in (('Source Computer', HELP_SOURCE_COMPUTER),
                            ('Receiver', HELP_DESTINATION_COMPUTER),
                            ('Relay', HELP_NETWORKED_COMPUTER),
                            ('Local Key', HELP_LOCAL_KEY),
                            ('Local Key Protection Key', HELP_PROTECTION_KEY)):
            with self.subTest(term=term):
                cursor = document.find(term)
                self.assertFalse(cursor.isNull())
                self.assertEqual(cursor.charFormat().foreground().color(), QColor(color))
        self.assertEqual(document.find('Relay').charFormat().anchorHref(), 'https://example.com/relay')
        self.assertTrue(document.find('Receiver').charFormat().font().bold())
        self.assertEqual(document.find('Sourcecraft').charFormat().foreground().style(), Qt.BrushStyle.NoBrush)
        repeated = document.find('Source Computer', document.find('Source Computer'))
        self.assertFalse(repeated.isNull())
        self.assertEqual(repeated.charFormat().foreground().color(), QColor(HELP_SOURCE_COMPUTER))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_setting_validation_accepts_only_hex_colors(self) -> None:
        """Format valid appearance colors and use the caller's default for invalid values."""
        for color, expected in (('#AbCdEf', '#abcdef'), ('ABCDEF', '#abcdef'),
                                (' #5798e8 ', '#5798e8'), ('#abc', '#123456'), (None, '#123456')):
            with self.subTest(color=color):
                self.assertEqual(validated_accent_color(color, '#123456'), expected)

    def test_saved_accent_reads_current_file_without_writing_or_reusing_another_profile(self) -> None:
        """Use the latest valid cache value and handle malformed files without changing their contents."""
        self.assertEqual(TRANSMITTER_GUI_SETTINGS_PATH, Path(DataDir.USER_DATA) / '.tx_gui_settings.json')
        path = self.root / TRANSMITTER_GUI_SETTINGS_PATH.name
        for data, expected in (({'accent_color': '#ABCDEF', 'other': 7}, '#abcdef'),
                               ({'accent_color': '#5798e8'}, '#5798e8'),
                               ({'accent_color': 'invalid'}, '#123456'), ({}, '#123456'),
                               (['#5798e8'], '#123456')):
            with self.subTest(data=data):
                content = json.dumps(data)
                path.write_text(content, encoding='utf-8')
                with patch('src.gui.transmitter.common.TRANSMITTER_GUI_SETTINGS_PATH', path):
                    self.assertEqual(saved_gui_accent_color('#123456'), expected)
                self.assertEqual(path.read_text(encoding='utf-8'), content)
        for content in (b'not json', b'\xff'):
            path.write_bytes(content)
            with patch('src.gui.transmitter.common.TRANSMITTER_GUI_SETTINGS_PATH', path):
                self.assertEqual(saved_gui_accent_color('#123456'), '#123456')
            self.assertEqual(path.read_bytes(), content)
        path.unlink()
        for missing_or_directory in (path, self.root):
            with patch('src.gui.transmitter.common.TRANSMITTER_GUI_SETTINGS_PATH', missing_or_directory):
                self.assertEqual(saved_gui_accent_color('#123456'), '#123456')

    def test_trust_color_uses_the_configured_level_map(self) -> None:
        """Map each trust level to its configured display color."""
        for level in TrustLevel:
            with self.subTest(level=level):
                self.assertEqual(trust_level_color(level), TRUST_LEVEL_COLORS[level])


if __name__ == '__main__':
    unittest.main()
