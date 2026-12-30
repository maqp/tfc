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

import os
import unittest

from typing import ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QUrl
from PySide6.QtGui import QImage, QTextCursor, QTextDocument, QTextFormat
from PySide6.QtWidgets import QApplication, QPushButton, QTextEdit

# Test the private renderers directly to verify image geometry and control cleanup.
# noinspection PyProtectedMember
from src.gui.transmitter.help.inline_buttons import _button_image, _keycap_image, set_markdown_with_button_images


class TestInlineButtons(unittest.TestCase):
    """Render actual Qt images and preserve help prose and literal authoring examples."""

    app: ClassVar[QCoreApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain one application while rendering themed controls and documents."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a real text document for each rendering scenario."""
        self.text_edit = QTextEdit()

    def tearDown(self) -> None:
        """Retire the document and temporary controls through Qt's deletion queue."""
        self.text_edit.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_keycap_images_have_retina_padding_and_expand_for_long_keys(self) -> None:
        """Keep short keys legible and allow multiword keyboard labels to grow."""
        short = _keycap_image('A')
        long  = _keycap_image('Page Down')

        self.assertEqual(short.devicePixelRatio(), 2)
        self.assertEqual(long.devicePixelRatio(), 2)
        self.assertGreaterEqual(short.width(), 44)
        self.assertGreater(long.width(), short.width())
        self.assertEqual(long.height(), short.height())
        self.assertGreater(short.height(), 16)
        self.assertEqual(short.pixelColor(0, 0).alpha(), 0)
        self.assertGreater(short.pixelColor(short.width() // 2, short.height() // 2).alpha(), 0)

    def test_button_images_render_each_theme_and_release_temporary_controls(self) -> None:
        """Draw enabled primary, neutral and destructive examples with optional font sizes."""
        for theme in ('primary', 'neutralAction', 'danger'):
            for font_size in (None, 24):
                with self.subTest(theme=theme, font_size=font_size):
                    image = _button_image(self.text_edit, 'Continue', theme, font_size=font_size)
                    self.assertFalse(image.isNull())
                    self.assertEqual(image.devicePixelRatio(), 2)
                    self.assertGreater(image.width(), 0)
                    self.assertGreater(image.height(), 0)
                    self.assertGreater(image.pixelColor(image.width() // 2, image.height() // 2).alpha(), 0)
                    self.assertTrue(all(button.isHidden() for button in self.text_edit.findChildren(QPushButton)))
                    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
                    self.assertEqual(self.text_edit.findChildren(QPushButton), [])

    def test_valid_tags_install_images_with_exact_scale_and_keep_surrounding_prose(self) -> None:
        """Decode entities and quoted attributes while assigning each image its own resource."""
        cases = (('<kbd>Ctrl &amp; &lt;</kbd>', 'Ctrl & <', 'key', 1.0, None),
                 ('<KBD></KBD>', '', 'key', 1.0, None),
                 ('<btn>Continue</btn>', 'Continue', 'neutralAction', 1.0, None),
                 ('<btn class="">Continue</btn>', 'Continue', 'neutralAction', 1.0, None),
                 ('<btn CLASS="primary" SCALE="1.5" FONTSIZE="18PX">A &amp; B</btn>',
                  'A & B', 'primary', 1.5, 18),
                 ("<btn class='danger' scale='0.5' fontsize='12'>Delete</btn>", 'Delete', 'danger', 0.5, 12),
                 ('<btn class=neutralAction scale=1e-10>Small</btn>', 'Small', 'neutralAction', 1e-10, None))
        for tag, text, theme, scale, font_size in cases:
            with self.subTest(tag=tag):
                set_markdown_with_button_images(self.text_edit, f'Before {tag} after')
                self.assertEqual(self.text_edit.toPlainText(), 'Before \ufffc after')
                cursor = QTextCursor(self.text_edit.document())
                cursor.setPosition(len('Before '))
                cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor)
                image_format = cursor.charFormat().toImageFormat()
                self.assertTrue(image_format.isValid())
                self.assertEqual(image_format.name(), 'tfc-help-button:0')

                image: QImage = self.text_edit.document().resource(
                    QTextDocument.ResourceType.ImageResource, QUrl(image_format.name()))
                expected = (_keycap_image(text) if theme == 'key'
                            else _button_image(self.text_edit, text, theme, font_size=font_size))
                self.assertEqual(image.size(), expected.size())
                self.assertEqual(image, expected)
                self.assertEqual(image.devicePixelRatio(), 2)
                self.assertEqual(image_format.width(), max(1, round(image.width() * scale / 2)))
                self.assertEqual(image_format.height(), max(1, round(image.height() * scale / 2)))
                self.assertEqual(image_format.stringProperty(QTextFormat.Property.ImageAltText), text)

    def test_invalid_tags_reach_markdown_parser_unchanged_without_inline_images(self) -> None:
        """Leave unsupported themes, dimensions and malformed tags to Qt's Markdown parser."""
        tags = ('<btn class="unknown">Continue</btn>',
                '<btn scale="large">Continue</btn>',
                '<btn scale="nan">Continue</btn>',
                '<btn scale="inf">Continue</btn>',
                '<btn scale="-inf">Continue</btn>',
                '<btn scale="0">Continue</btn>',
                '<btn scale="-1">Continue</btn>',
                '<btn scale="1e308">Continue</btn>',
                '<btn fontsize="0">Continue</btn>',
                '<btn fontsize="12.5">Continue</btn>',
                '<btn fontsize="12pt">Continue</btn>',
                '<btn fontsize="">Continue</btn>',
                '<btn class>Continue</btn>',
                '<kbd>Ctrl\nEnter</kbd>',
                '<btn>Nested <kbd>invalid</btn>')
        for tag in tags:
            source = f'Before {tag} after'
            with self.subTest(tag=tag), \
                    patch('src.gui.transmitter.help.inline_buttons._button_image', wraps=_button_image) as render, \
                    patch.object(self.text_edit, 'setMarkdown', wraps=self.text_edit.setMarkdown) as markdown:
                set_markdown_with_button_images(self.text_edit, source)
                markdown.assert_called_once_with(source)
                self.assertNotIn('\ufffc', self.text_edit.toPlainText())
                if '1e308' in tag:
                    render.assert_called_once()
                else:
                    render.assert_not_called()

    def test_code_examples_restore_original_tags_and_leave_real_images_independent(self) -> None:
        """Preserve repeated inline and fenced examples alongside rendered keyboard and button tags."""
        key    = '<kbd>Enter</kbd>'
        button = '<btn class="primary">Send</btn>'
        source = f'{key} then {button}\n\n`{key}` and `{key}`\n\n```html\n{button}\n{button}\n```'

        set_markdown_with_button_images(self.text_edit, source)
        document = self.text_edit.document()
        text     = self.text_edit.toPlainText()

        self.assertTrue(text.startswith('\ufffc then \ufffc'))
        self.assertEqual(text.count('\ufffc'), 2)
        self.assertEqual(text.count(key), 2)
        self.assertEqual(text.count(button), 2)
        self.assertNotIn('<img', text)
        for index in range(6):
            image: QImage = document.resource(QTextDocument.ResourceType.ImageResource,
                                             QUrl(f'tfc-help-button:{index}'))
            self.assertFalse(image.isNull())

    def test_empty_alt_images_preserve_images_escapes_and_literal_examples(self) -> None:
        """Keep empty image labels without rewriting escaped markup or code examples."""
        source = ('tfc-help-empty-alt tfc-help-empty-alt-\n\n'
                  '![](diagram.png)\n\n'
                  r'\![](escaped.png)' + '\n\n'
                  '`![](inline.png)`\n\n```markdown\n![](fenced.png)\n```')
        with patch.object(self.text_edit, 'setMarkdown', wraps=self.text_edit.setMarkdown) as markdown:
            set_markdown_with_button_images(self.text_edit, source)
        self.assertIn(r'\![](escaped.png)', markdown.call_args.args[0])
        text = self.text_edit.toPlainText()
        self.assertEqual(text.count('\ufffc'), 1)
        self.assertIn('\n!\n', text)
        self.assertIn('![](inline.png)', text)
        self.assertIn('![](fenced.png)', text)
        cursor = self.text_edit.document().find('\ufffc')
        image = cursor.charFormat().toImageFormat()
        self.assertEqual(image.name(), 'diagram.png')
        self.assertEqual(image.stringProperty(QTextFormat.Property.ImageAltText), '')

    def test_plain_markdown_and_reload_replace_visible_images_without_stale_tags(self) -> None:
        """Allow ordinary Markdown and replace each previous document on a subsequent render."""
        set_markdown_with_button_images(self.text_edit, '<kbd>Enter</kbd>')
        self.assertEqual(self.text_edit.toPlainText(), '\ufffc')
        for markdown, expected in (('**Plain** help', 'Plain help'), ('', '')):
            with self.subTest(markdown=markdown):
                set_markdown_with_button_images(self.text_edit, markdown)
                self.assertEqual(self.text_edit.toPlainText(), expected)


if __name__ == '__main__':
    unittest.main()
