"""Test how QTextDocument renders PSK warning styles.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtGui import QColor, QFontInfo, QTextDocument
from PySide6.QtWidgets import QApplication

from src.gui.common.theme.colors import ACCENT_HIGHLIGHT, TEXT_CAUTION, TEXT_HEADER, TEXT_NORMAL, WHITE
from src.gui.common.theme.fonts import ATKINSON_MONO_HTML
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_warning_style import psk_import_warning_document_style


class TestPSKImportWarningDocumentStyle(unittest.TestCase):
    """Check how Qt renders the warning text and its formatting."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a GUI application for Qt document fonts."""
        cls.app = QApplication.instance() or QApplication([])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_document_preserves_caution_headings_quoted_warning_and_distinct_text_roles(self) -> None:
        """Warning/caution text remains distinct from secondary headings, ordinary text and emphasized secrets."""
        document = QTextDocument()
        document.setDefaultStyleSheet(psk_import_warning_document_style())
        document.setHtml('<html><body><h1>Primary warning</h1><h2>Section heading</h2><p>Ordinary text '
                         '<strong>Important secret</strong> <em>Emphasized text</em></p>'
                         '<blockquote>Quoted caution</blockquote></body></html>')
        for text, color in [('Primary warning', TEXT_CAUTION), ('Section heading', ACCENT_HIGHLIGHT),
                            ('Ordinary text', TEXT_NORMAL), ('Important secret', WHITE),
                            ('Emphasized text', TEXT_HEADER), ('Quoted caution', TEXT_CAUTION)]:
            with self.subTest(role=text):
                cursor = document.find(text)
                self.assertFalse(cursor.isNull())
                self.assertEqual(cursor.charFormat().foreground().color(), QColor(color))
        self.assertIn(ATKINSON_MONO_HTML, document.defaultStyleSheet())
        self.assertGreater(QFontInfo(document.find('Primary warning').charFormat().font()).pixelSize(),
                           QFontInfo(document.find('Ordinary text').charFormat().font()).pixelSize())
        self.assertTrue(document.find('Important secret').charFormat().font().bold())


if __name__ == '__main__':
    unittest.main()
