"""Test icon rendering, alpha cropping, and independent presentation values.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QImage, QPixmap
from PySide6.QtWidgets import QApplication, QDialog

from src.gui.common.theme.colors import TEXT_NORMAL
from src.gui.common.widgets.icons import (
    alpha_cropped_icon,
    application_icon,
    configure_application_identity,
    diode_icon,
    DIODE_ICON_PATH,
    emoji_browser_icon,
    EMOJI_BROWSER_ICON_PATH,
    key_icon,
    link_icon,
    LINK_ICON_PATH,
    pin_icon,
    text_icon,
    tinted_pixmap,
    traffic_masking_icon,
    TRAFFIC_MASKING_ICON_PATH,
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TestIcons(unittest.TestCase):
    """Test image outputs without depending on native font glyph geometry."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the GUI application alive for pixmap and painter operations."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Use isolated PNG fixtures and discard cached icons after the test."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        alpha_cropped_icon.cache_clear()
        self.addCleanup(alpha_cropped_icon.cache_clear)
        pin_icon.cache_clear()
        self.addCleanup(pin_icon.cache_clear)

    def test_tint_preserves_alpha_and_does_not_modify_source_or_other_tint(self) -> None:
        """Two differently colored icons must preserve their own source transparency."""
        image = QImage(3, 2, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        image.setPixelColor(0, 0, QColor(255, 0, 0, 255))
        image.setPixelColor(1, 0, QColor(0, 0, 255, 128))
        image.setPixelColor(2, 1, QColor(0, 255, 0, 32))
        source = QPixmap.fromImage(image)
        original = source.toImage()
        first = tinted_pixmap(source, '#112233').toImage()
        second = tinted_pixmap(source, '#aabbcc').toImage()
        self.assertEqual(source.toImage(), original)
        self.assertEqual(first.size(), image.size())
        self.assertEqual(first.pixelColor(0, 0), QColor('#112233'))
        self.assertEqual(second.pixelColor(0, 0), QColor('#aabbcc'))
        for y in range(image.height()):
            for x in range(image.width()):
                with self.subTest(x=x, y=y):
                    self.assertEqual(first.pixelColor(x, y).alpha(), original.pixelColor(x, y).alpha())
                    self.assertEqual(second.pixelColor(x, y).alpha(), original.pixelColor(x, y).alpha())

    def test_launcher_icon_uses_checkout_then_installed_asset(self) -> None:
        """Installation moves the PNG out of the checkout; both layouts must work."""
        checkout = self.directory / 'checkout.png'
        installed = self.directory / 'installed.png'
        image = QImage(8, 8, QImage.Format.Format_ARGB32)
        for path, color in ((checkout, 'red'), (installed, 'blue')):
            image.fill(QColor(color))
            self.assertTrue(image.save(str(path)))
        with patch('src.gui.common.widgets.icons.LAUNCHER_ICON_PATHS', (checkout, installed)):
            self.assertEqual(application_icon().pixmap(8, 8).toImage().pixelColor(0, 0), QColor('red'))
            checkout.unlink()
            self.assertEqual(application_icon().pixmap(8, 8).toImage().pixelColor(0, 0), QColor('blue'))
            checkout.write_bytes(b'not a PNG')
            self.assertEqual(application_icon().pixmap(8, 8).toImage().pixelColor(0, 0), QColor('blue'))
            installed.unlink()
            with patch('src.gui.common.widgets.icons.QIcon.fromTheme', return_value=QIcon()) as theme:
                self.assertTrue(application_icon().isNull())
            theme.assert_called_once_with('tfc')

    def test_native_identity_matches_launcher_and_dialogs_inherit_launcher_logo(self) -> None:
        """Configure desktop association and the default icon before creating dialogs."""
        app = self.app
        assert isinstance(app, QApplication)
        original_name, original_desktop, original_icon = app.applicationName(), app.desktopFileName(), app.windowIcon()
        self.addCleanup(app.setApplicationName, original_name)
        self.addCleanup(app.setDesktopFileName, original_desktop)
        self.addCleanup(app.setWindowIcon, original_icon)
        for name in ('tfc-transmitter', 'tfc-receiver', 'tfc-relay', 'tfc-local-test',
                     'tfc-transmitter-qubes', 'tfc-receiver-qubes', 'tfc-relay-qubes'):
            with self.subTest(name=name):
                configure_application_identity(app, name)
                self.assertEqual(app.applicationName(), name)
                self.assertEqual(app.desktopFileName(), name)
                dialog = QDialog()
                self.assertFalse(dialog.windowIcon().isNull())
                self.assertEqual(dialog.windowIcon().cacheKey(), app.windowIcon().cacheKey())
                dialog.deleteLater()

    def test_platform_launcher_fallback_only_applies_when_default_is_absent(self) -> None:
        """Tails and development installations have their own desktop entry names."""
        app = self.app
        assert isinstance(app, QApplication)
        original_name, original_desktop, original_icon = app.applicationName(), app.desktopFileName(), app.windowIcon()
        self.addCleanup(app.setApplicationName, original_name)
        self.addCleanup(app.setDesktopFileName, original_desktop)
        self.addCleanup(app.setWindowIcon, original_icon)
        with patch('src.gui.common.widgets.icons.DESKTOP_ENTRIES_PATH', self.directory):
            for name, fallback in (('tfc-relay', 'tfc-relay-tails'), ('tfc-local-test', 'tfc-dev')):
                with self.subTest(name=name):
                    configure_application_identity(app, name, fallback)
                    self.assertEqual(app.desktopFileName(), name)
                    (self.directory / f'{fallback}.desktop').touch()
                    configure_application_identity(app, name, fallback)
                    self.assertEqual(app.desktopFileName(), fallback)
                    self.assertEqual(app.applicationName(), fallback)
                    (self.directory / f'{name}.desktop').touch()
                    configure_application_identity(app, name, fallback)
                    self.assertEqual(app.desktopFileName(), name)

    def test_crop_ignores_glow_at_threshold_and_keeps_outermost_visible_pixels(self) -> None:
        """Retain both boundary pixels without an off-by-one crop or soft-glow padding."""
        image = QImage(8, 6, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        image.setPixelColor(1, 1, QColor(255, 255, 255, 32))
        image.setPixelColor(2, 2, QColor(255, 0, 0, 255))
        image.setPixelColor(5, 4, QColor(0, 0, 255, 128))
        image.setPixelColor(7, 5, QColor(255, 255, 255, 1))
        path = self.directory / 'glow.png'
        self.assertTrue(image.save(str(path)))
        cropped = alpha_cropped_icon(path).pixmap(8, 6).toImage()
        self.assertEqual((cropped.width(), cropped.height()), (4, 3))
        self.assertEqual(cropped.pixelColor(0, 0), QColor('red'))
        self.assertEqual(cropped.pixelColor(3, 2).alpha(), 128)
        self.assertEqual(cropped.pixelColor(1, 1).alpha(), 0)

    def test_threshold_and_asset_path_do_not_share_wrong_cached_result(self) -> None:
        """The same path at another threshold and another path must keep distinct crops."""
        image = QImage(8, 6, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        image.setPixelColor(2, 2, QColor(255, 0, 0, 255))
        image.setPixelColor(5, 4, QColor(0, 0, 255, 128))
        first_path = self.directory / 'first.png'
        self.assertTrue(image.save(str(first_path)))
        other = QImage(8, 6, QImage.Format.Format_ARGB32)
        other.fill(Qt.GlobalColor.transparent)
        other.setPixelColor(4, 3, QColor('green'))
        second_path = self.directory / 'second.png'
        self.assertTrue(other.save(str(second_path)))
        self.assertEqual(alpha_cropped_icon(first_path).pixmap(8, 6).size().toTuple(), (4, 3))
        self.assertEqual(alpha_cropped_icon(first_path, 128).pixmap(8, 6).size().toTuple(), (1, 1))
        self.assertEqual(alpha_cropped_icon(second_path).pixmap(8, 6).toImage().pixelColor(0, 0), QColor('green'))
        self.assertEqual(alpha_cropped_icon(first_path).pixmap(8, 6).size().toTuple(), (4, 3))

    def test_fully_transparent_asset_retains_its_canvas(self) -> None:
        """An asset with no visible symbol must not acquire an invalid crop rectangle."""
        image = QImage(8, 6, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        path = self.directory / 'transparent.png'
        self.assertTrue(image.save(str(path)))
        output = alpha_cropped_icon(path).pixmap(8, 6).toImage()
        self.assertEqual(output.size(), image.size())
        self.assertTrue(all(output.pixelColor(x, y).alpha() == 0 for y in range(6) for x in range(8)))

    def test_missing_or_corrupt_asset_returns_an_empty_icon(self) -> None:
        """Unavailable image assets must not interrupt GUI construction."""
        corrupt_path = self.directory / 'corrupt.png'
        corrupt_path.write_bytes(b'not a PNG')
        for path in (self.directory / 'missing.png', corrupt_path):
            with self.subTest(path=path):
                self.assertTrue(alpha_cropped_icon(path).isNull())

    def test_named_icons_load_their_exact_asset(self) -> None:
        """Diode, link, and traffic-masking helpers must not cross-wire image assets."""
        for factory, path in ((diode_icon, DIODE_ICON_PATH), (link_icon, LINK_ICON_PATH),
                              (traffic_masking_icon, TRAFFIC_MASKING_ICON_PATH)):
            with self.subTest(factory=factory.__name__):
                sentinel = QIcon()
                with patch('src.gui.common.widgets.icons.alpha_cropped_icon', return_value=sentinel) as crop:
                    self.assertIs(factory(), sentinel)
                crop.assert_called_once_with(path)

    def test_emoji_browser_icon_preserves_the_exact_asset_canvas(self) -> None:
        """Load the browser asset without cropping away its intended button spacing."""
        self.assertTrue(EMOJI_BROWSER_ICON_PATH.is_file())
        image = QImage(8, 6, QImage.Format.Format_ARGB32)
        image.fill(Qt.GlobalColor.transparent)
        image.setPixelColor(3, 2, QColor('red'))
        path = self.directory / 'emoji_browser.png'
        self.assertTrue(image.save(str(path)))
        with patch('src.gui.common.widgets.icons.EMOJI_BROWSER_ICON_PATH', path):
            rendered = emoji_browser_icon().pixmap(image.size()).toImage()
        self.assertEqual(rendered.size(), image.size())
        self.assertEqual(rendered.pixelColor(3, 2), QColor('red'))
        self.assertEqual(rendered.pixelColor(0, 0).alpha(), 0)

    def test_text_icons_use_transparent_canvas_and_requested_symbol_geometry(self) -> None:
        """Symbol, font size, and vertical offset must affect the rendered menu icon."""
        normal = text_icon('X').pixmap(24, 24).toImage()
        shifted = text_icon('X', point_size=12, y_offset=3).pixmap(24, 24).toImage()
        other = text_icon('O').pixmap(24, 24).toImage()
        self.assertEqual(normal.size().toTuple(), (24, 24))
        self.assertNotEqual(normal, shifted)
        self.assertNotEqual(normal, other)
        self.assertEqual(normal.pixelColor(0, 0).alpha(), 0)
        opaque_colors = [normal.pixelColor(x, y) for y in range(24) for x in range(24)
                         if normal.pixelColor(x, y).alpha() == 255]
        self.assertTrue(opaque_colors)
        self.assertTrue(all(color == QColor(TEXT_NORMAL) for color in opaque_colors))

    def test_key_icon_draws_a_ring_shaft_and_teeth_on_transparency(self) -> None:
        """The compact key shape must remain visible with empty space around it."""
        image = key_icon().pixmap(24, 24).toImage()
        self.assertEqual(image.size().toTuple(), (24, 24))
        self.assertEqual(image.pixelColor(0, 0).alpha(), 0)
        self.assertEqual(image.pixelColor(7, 11).alpha(), 0)
        for x, y in ((4, 11), (14, 12), (16, 15), (19, 14)):
            with self.subTest(x=x, y=y):
                self.assertGreater(image.pixelColor(x, y).alpha(), 0)

    def test_pin_icon_is_cached_and_uses_only_the_theme_color_on_transparency(self) -> None:
        """Render a visible monochrome pin without introducing emoji colors or an opaque background."""
        icon  = pin_icon()
        image = icon.pixmap(24, 24).toImage()
        self.assertFalse(icon.isNull())
        self.assertIs(pin_icon(), icon)
        self.assertEqual(image.size().toTuple(), (24, 24))
        self.assertEqual(image.pixelColor(0, 0).alpha(), 0)
        self.assertEqual(image.pixelColor(23, 23).alpha(), 0)
        opaque_colors = [image.pixelColor(x, y) for y in range(24) for x in range(24)
                         if image.pixelColor(x, y).alpha() == 255]
        self.assertTrue(opaque_colors)
        self.assertTrue(all(color == QColor(TEXT_NORMAL) for color in opaque_colors))


if __name__ == '__main__':
    unittest.main()
