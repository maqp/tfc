"""Test registration and monospace presentation of security-critical values.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtGui import QFont, QFontDatabase, QFontInfo, QFontMetrics, QGuiApplication
from PySide6.QtWidgets import QApplication

from src.gui.common.theme import fonts


class TestFonts(unittest.TestCase):
    """Use real Qt fonts, observing only the font database/startup boundaries when necessary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep Qt alive while the font database and metrics are used."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Restore registration cache state and discard resource fixtures after each test."""
        registration = patch('src.gui.common.theme.fonts._application_fonts_registered', False)
        registration.start()
        self.addCleanup(registration.stop)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_font_preserves_fallback_stack_and_independent_size_and_weight(self) -> None:
        """Unavailable bundled fonts still return the intended mono stack without mutating another request."""
        with patch('src.gui.common.theme.fonts.ATKINSON_MONO_FONT_FILE', self.directory / 'missing.otf'):
            ordinary = fonts.atkinson_mono_font()
            emphasized = fonts.atkinson_mono_font(17, bold=True)
        expected = ['Atkinson Hyperlegible Mono', 'DejaVu Sans Mono', 'Noto Sans Mono', 'monospace']
        self.assertEqual(ordinary.families(), expected)
        self.assertEqual(emphasized.families(), expected)
        self.assertEqual(ordinary.pointSize(), QFont().pointSize())
        self.assertFalse(ordinary.bold())
        self.assertEqual(emphasized.pointSize(), 17)
        self.assertTrue(emphasized.bold())
        self.assertEqual(ordinary.styleHint(), QFont.StyleHint.Monospace)
        self.assertTrue(ordinary.fixedPitch())
        emphasized.setPointSize(23)
        self.assertEqual(ordinary.pointSize(), QFont().pointSize())

    def test_qss_and_html_font_stacks_preserve_family_order_and_optional_declarations(self) -> None:
        """Rich text and Qt stylesheets use the same mono-family priority for codes and keys."""
        expected = ('font-family: "Atkinson Hyperlegible Mono", "DejaVu Sans Mono", '
                    '"Noto Sans Mono", monospace;')
        self.assertEqual(fonts.atkinson_mono_qss(), expected)
        self.assertEqual(fonts.atkinson_mono_qss(18), expected + ' font-size: 18pt;')
        self.assertEqual(fonts.atkinson_mono_qss(bold=True), expected + ' font-weight: 700;')
        self.assertEqual(fonts.atkinson_mono_qss(18, bold=True), expected + ' font-size: 18pt; font-weight: 700;')
        self.assertEqual(fonts.ATKINSON_MONO_HTML,
                         '&quot;Atkinson Hyperlegible Mono&quot;, &quot;DejaVu Sans Mono&quot;, '
                         '&quot;Noto Sans Mono&quot;, monospace')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_before_application_startup_registration_does_not_call_font_database(self) -> None:
        """Registration attempted before a GUI application exists stays available for later retry."""
        # QGuiApplication inherits instance(); PyCharm misses it in this patch target.
        # noinspection PyUnresolvedReferences
        with patch.object(QGuiApplication, 'instance', return_value=None), \
                patch('src.gui.common.theme.fonts.QFontDatabase.addApplicationFont') as add:
            self.assertFalse(fonts.register_application_fonts())
            add.assert_not_called()

    def test_missing_resource_does_not_call_font_database(self) -> None:
        """A missing bundled resource must not be treated as successfully registered."""
        with patch('src.gui.common.theme.fonts.ATKINSON_MONO_FONT_FILE', self.directory / 'missing.otf'), \
                patch('src.gui.common.theme.fonts.QFontDatabase.addApplicationFont') as add:
            self.assertFalse(fonts.register_application_fonts())
            add.assert_not_called()

    def test_rejected_font_file_allows_a_later_valid_registration(self) -> None:
        """A corrupt resource must not poison the process-wide success cache."""
        invalid = self.directory / 'invalid.otf'
        invalid.write_bytes(b'not an OpenType font')
        with patch('src.gui.common.theme.fonts.ATKINSON_MONO_FONT_FILE', invalid):
            self.assertFalse(fonts.register_application_fonts())
        with patch('src.gui.common.theme.fonts.QFontDatabase.addApplicationFont', return_value=7) as add, \
                patch('src.gui.common.theme.fonts.QFontDatabase.applicationFontFamilies',
                      return_value=['Atkinson Hyperlegible Mono']):
            self.assertTrue(fonts.register_application_fonts())
            add.assert_called_once_with(str(fonts.ATKINSON_MONO_FONT_FILE))

    def test_unexpected_registered_family_is_not_cached_as_success(self) -> None:
        """Qt accepting a file with another family must not silently claim the required mono font."""
        with patch('src.gui.common.theme.fonts.QFontDatabase.addApplicationFont', return_value=7) as add, \
                patch('src.gui.common.theme.fonts.QFontDatabase.applicationFontFamilies',
                      side_effect=[['Other Font'], ['Atkinson Hyperlegible Mono']]) as families:
            self.assertFalse(fonts.register_application_fonts())
            self.assertTrue(fonts.register_application_fonts())
            self.assertTrue(fonts.register_application_fonts())
            self.assertEqual(add.call_count, 2)
            self.assertEqual(families.call_count, 2)
            families.assert_called_with(7)

    def test_bundled_font_registers_once_and_renders_equal_width_characters(self) -> None:
        """Use the actual bundled resource and prove glyph widths are monospace after registration."""
        add_application_font = QFontDatabase.addApplicationFont

        def add_font(path: str) -> int:
            """Track each real registration so the Qt font database is restored afterward."""
            font_id = add_application_font(path)
            if font_id >= 0:
                self.addCleanup(QFontDatabase.removeApplicationFont, font_id)
            return font_id

        with patch('src.gui.common.theme.fonts.QFontDatabase.addApplicationFont', side_effect=add_font) as add:
            self.assertTrue(fonts.register_application_fonts())
            font = fonts.atkinson_mono_font(18)
            self.assertTrue(fonts.register_application_fonts())
            add.assert_called_once_with(str(fonts.ATKINSON_MONO_FONT_FILE))
            self.assertEqual(QFontInfo(font).family(), 'Atkinson Hyperlegible Mono')
            metrics = QFontMetrics(font)
            self.assertGreater(metrics.horizontalAdvance('i'), 0)
            self.assertEqual(metrics.horizontalAdvance('i'), metrics.horizontalAdvance('W'))
            self.assertEqual(metrics.horizontalAdvance('0'), metrics.horizontalAdvance('8'))


if __name__ == '__main__':
    unittest.main()
