"""Test the saved accent color and its button preview."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication

from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.settings.accent_color_selector.accent_color_button import AccentColorButton


class TestAccentColorButton(unittest.TestCase):
    """Keep displayed labels and swatches attached to the selected color."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application while rendering color icons."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a button with a distinctive valid color."""
        self.button = AccentColorButton('#112233')

    def tearDown(self) -> None:
        """Release the button and its Qt children."""
        self.button.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_label_and_swatch_follow_the_selected_color(self) -> None:
        """A changed color replaces both text and icon rather than retaining an old preview."""
        self.assertEqual(self.button.text(), '#112233')
        self.assertEqual(self.button.color(), '#112233')
        self.button.set_color('#ABCDEF')
        self.assertEqual(self.button.text(), '#abcdef')
        self.assertEqual(self.button.color(), '#abcdef')
        image = self.button.icon().pixmap(26, 20).toImage()
        self.assertEqual(image.pixelColor(13, 10).name(), '#abcdef')
        self.assertEqual(image.pixelColor(0, 0).alpha(), 0)
        self.button.set_color('invalid color')
        self.assertEqual(self.button.color(), ACCENT)
        self.assertEqual(self.button.text(), ACCENT)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_programmatic_updates_do_not_activate_the_picker(self) -> None:
        """Only an explicit click requests opening the picker."""
        clicked = QSignalSpy(self.button.clicked)
        self.button.set_color('#445566')
        self.assertEqual(clicked.count(), 0)
        self.button.click()
        self.assertEqual(clicked.count(), 1)
