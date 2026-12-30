"""Test the shared status indicator's appearance and color isolation.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication

from src.gui.common.status_icons import StatusIconFactory
from src.gui.common.theme.colors import STATUS_OFFLINE, STATUS_ONLINE


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TestStatusIcons(unittest.TestCase):
    """Render distinct state colors without changing previously created icons."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep a GUI application alive while creating pixmaps."""
        cls.app = QApplication.instance() or QApplication([])

    def test_status_indicator_is_a_small_circle_on_transparency(self) -> None:
        """Draw a solid center while preserving transparent space around the dot."""
        icon = StatusIconFactory.status_icon('#123456')
        self.assertFalse(icon.isNull())
        image = icon.pixmap(14, 14).toImage()
        self.assertEqual((image.width(), image.height()), (14, 14))
        self.assertEqual(image.pixelColor(7, 7), QColor('#123456'))
        for x, y in ((0, 0), (13, 0), (0, 13), (13, 13), (1, 7), (7, 1)):
            with self.subTest(x=x, y=y):
                self.assertEqual(image.pixelColor(x, y).alpha(), 0)

    def test_online_and_offline_icons_retain_their_own_color(self) -> None:
        """Creating an offline icon must not recolor an existing online icon."""
        online = StatusIconFactory.status_icon(STATUS_ONLINE)
        offline = StatusIconFactory.status_icon(STATUS_OFFLINE)
        self.assertEqual(online.pixmap(14, 14).toImage().pixelColor(7, 7), QColor(STATUS_ONLINE))
        self.assertEqual(offline.pixmap(14, 14).toImage().pixelColor(7, 7), QColor(STATUS_OFFLINE))
        self.assertNotEqual(STATUS_ONLINE, STATUS_OFFLINE)


if __name__ == '__main__':
    unittest.main()
