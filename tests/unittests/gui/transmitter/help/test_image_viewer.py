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

from typing import cast, ClassVar

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QImage, QMouseEvent, QWheelEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.common.theme.colors import DARK, HELP_IMAGE_MARGIN
from src.gui.transmitter.help.image_viewer import HelpImageViewer


class TestHelpImageViewer(unittest.TestCase):
    """Exercise fit, painting, zoom, pan, and dismissal in a real Qt dialog."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the Qt application alive throughout the viewer tests."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a landscape illustration in a taller window."""
        self.owner = QWidget()
        self.addCleanup(QCoreApplication.sendPostedEvents, None, QEvent.Type.DeferredDelete)
        self.addCleanup(self.owner.deleteLater)

        image = QImage(400, 200, QImage.Format.Format_RGB32)
        image.fill(QColor('red'))
        self.viewer = HelpImageViewer(self.owner, image)
        self.viewer.resize(400, 300)
        self.viewer.show()
        self.app.processEvents()

    def image_rect(self) -> QRectF:
        """Return the rectangle the viewer uses to paint the illustration."""
        return self.viewer._image_rect(self.viewer._viewport_rect())

    def scroll(self,
               position  : QPoint,
               delta     : int,
               modifiers : Qt.KeyboardModifier,
               ) -> bool:
        """Send a wheel event and return whether the viewer used it."""
        event = QWheelEvent(QPointF(position), QPointF(self.viewer.mapToGlobal(position)),
                            QPoint(), QPoint(0, delta), Qt.MouseButton.NoButton, modifiers,
                            Qt.ScrollPhase.NoScrollPhase, False)
        QApplication.sendEvent(self.viewer, event)
        return event.isAccepted()

    def send_mouse(self,
                   event_type : QEvent.Type,
                   position   : QPoint,
                   button     : Qt.MouseButton,
                   buttons    : Qt.MouseButton,
                   ) -> bool:
        """Send a mouse event at a precise dialog position."""
        event = QMouseEvent(event_type, QPointF(position), QPointF(self.viewer.mapToGlobal(position)),
                            button, buttons, Qt.KeyboardModifier.NoModifier)
        QApplication.sendEvent(self.viewer, event)
        return event.isAccepted()

    def test_viewer_paints_the_fitted_image_dark_letterbox_and_translucent_margin(self) -> None:
        """Paint the centered image and retain the same translucent margin after repaint."""
        self.assertIs(self.viewer.parentWidget(), self.owner)
        self.assertEqual(self.viewer.windowModality(), Qt.WindowModality.WindowModal)
        self.assertTrue(self.viewer.windowFlags() & Qt.WindowType.FramelessWindowHint)
        self.assertTrue(self.viewer.testAttribute(Qt.WidgetAttribute.WA_DeleteOnClose))
        self.assertEqual(self.image_rect(), QRectF(8, 54, 384, 192))
        self.assertEqual(self.viewer.cursor().shape(), Qt.CursorShape.PointingHandCursor)

        canvas = self.viewer.grab().toImage()
        scale  = canvas.devicePixelRatio()
        margin = canvas.pixelColor(0, 0)
        self.assertEqual(margin.alpha(), HELP_IMAGE_MARGIN[3])
        self.assertEqual(canvas.pixelColor(round(200 * scale), round(20 * scale)), QColor(DARK))
        self.assertEqual(canvas.pixelColor(round(200 * scale), round(150 * scale)), QColor('red'))
        self.viewer.repaint()
        self.assertEqual(self.viewer.grab().toImage().pixelColor(0, 0), margin)

        self.assertTrue(self.scroll(QPoint(200, 150), 600, Qt.KeyboardModifier.ControlModifier))
        canvas = self.viewer.grab().toImage()
        self.assertEqual(canvas.pixelColor(0, 0), margin)
        self.assertEqual(canvas.pixelColor(round(200 * scale), round(20 * scale)), QColor('red'))

    def test_ctrl_wheel_zooms_around_the_pointer_and_restores_fit(self) -> None:
        """Require a vertical Ctrl-wheel step and keep the point under the pointer fixed."""
        position = QPoint(240, 150)
        original = self.image_rect()
        ctrl     = Qt.KeyboardModifier.ControlModifier

        self.assertFalse(self.scroll(position, 120, Qt.KeyboardModifier.NoModifier))
        self.assertFalse(self.scroll(position, 0, ctrl))
        self.assertEqual(self.image_rect(), original)

        self.assertTrue(self.scroll(position, 120, ctrl))
        zoomed = self.image_rect()
        self.assertAlmostEqual(float(zoomed.width()), float(original.width()) * 1.2)
        zoomed_anchor   = (position.x() - zoomed.left()) / zoomed.width()
        original_anchor = (position.x() - original.left()) / original.width()
        self.assertAlmostEqual(float(zoomed_anchor), float(original_anchor))
        self.assertEqual(zoomed.center().y(), original.center().y())
        self.assertEqual(self.viewer.cursor().shape(), Qt.CursorShape.OpenHandCursor)

        self.assertTrue(self.scroll(position, 4800, ctrl))
        self.assertAlmostEqual(float(self.image_rect().width()), float(original.width()) * 8)
        self.assertTrue(self.scroll(position, -4800, ctrl))
        self.assertEqual(self.image_rect(), original)
        self.assertEqual(self.viewer.cursor().shape(), Qt.CursorShape.PointingHandCursor)

    def test_zoom_can_show_large_images_at_their_original_pixel_size(self) -> None:
        """Allow an illustration with a small fit scale to zoom beyond eight times fit."""
        image = QImage(4096, 1024, QImage.Format.Format_RGB32)
        image.fill(QColor('red'))
        self.viewer.close()
        self.viewer = HelpImageViewer(self.owner, image)
        self.viewer.resize(400, 300)
        self.viewer.show()

        self.assertTrue(self.scroll(QPoint(200, 150), 4800, Qt.KeyboardModifier.ControlModifier))
        self.assertAlmostEqual(self.image_rect().width(), image.width())

    def test_drag_pans_after_the_threshold_and_clamps_on_drag_and_resize(self) -> None:
        """Pan only during a drag and keep each axis within the current image limits."""
        start     = QPoint(200, 150)
        left      = Qt.MouseButton.LeftButton
        no_button = Qt.MouseButton.NoButton
        ctrl      = Qt.KeyboardModifier.ControlModifier
        threshold = QApplication.startDragDistance()

        self.assertTrue(self.scroll(start, 120, ctrl))
        original = self.image_rect()
        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonPress, start, left, left))
        self.assertTrue(self.send_mouse(QEvent.Type.MouseMove, start + QPoint(threshold - 1, 0), no_button, left))
        self.assertEqual(self.image_rect(), original)
        self.assertEqual(self.viewer.cursor().shape(), Qt.CursorShape.OpenHandCursor)

        self.assertTrue(self.send_mouse(QEvent.Type.MouseMove, start + QPoint(threshold, 0), no_button, left))
        self.assertGreater(float(self.image_rect().center().x()), float(original.center().x()))
        self.assertEqual(self.viewer.cursor().shape(), Qt.CursorShape.ClosedHandCursor)

        end = QPoint(390, 285)
        self.assertTrue(self.send_mouse(QEvent.Type.MouseMove, end, no_button, left))
        panned = self.image_rect()
        self.assertAlmostEqual(panned.left(), 8)
        self.assertAlmostEqual(float(panned.center().y()), float(original.center().y()))
        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonRelease, end, left, no_button))
        self.assertTrue(self.viewer.isVisible())
        self.assertEqual(self.viewer.cursor().shape(), Qt.CursorShape.OpenHandCursor)

        self.viewer.resize(800, 300)
        self.assertAlmostEqual(self.image_rect().center().x(), 400)

    def test_dragging_at_fit_size_keeps_the_image_and_dialog_in_place(self) -> None:
        """Treat a large movement as a drag even when zooming has not enabled panning."""
        start     = QPoint(200, 150)
        end       = start + QPoint(QApplication.startDragDistance(), 0)
        left      = Qt.MouseButton.LeftButton
        no_button = Qt.MouseButton.NoButton
        original  = self.image_rect()

        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonPress, start, left, left))
        self.assertTrue(self.send_mouse(QEvent.Type.MouseMove, end, no_button, left))
        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonRelease, end, left, no_button))
        self.assertEqual(self.image_rect(), original)
        self.assertEqual(self.viewer.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        self.assertTrue(self.viewer.isVisible())

    def test_untracked_mouse_events_keep_the_dialog_open_and_a_left_click_dismisses_it(self) -> None:
        """Ignore other buttons and releases without a press, then dismiss on a left click."""
        start     = QPoint(200, 150)
        end       = start + QPoint(QApplication.startDragDistance(), 0)
        left      = Qt.MouseButton.LeftButton
        right     = Qt.MouseButton.RightButton
        no_button = Qt.MouseButton.NoButton
        rejected  = QSignalSpy(self.viewer.rejected)

        self.assertFalse(self.send_mouse(QEvent.Type.MouseButtonPress, start, right, right))
        self.assertFalse(self.send_mouse(QEvent.Type.MouseMove, end, no_button, right))
        self.assertFalse(self.send_mouse(QEvent.Type.MouseButtonRelease, end, right, no_button))
        self.assertFalse(self.send_mouse(QEvent.Type.MouseButtonRelease, end, left, no_button))

        self.viewer.setMouseTracking(True)
        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonPress, start, left, left))
        self.assertFalse(self.send_mouse(QEvent.Type.MouseMove, end, no_button, no_button))
        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonRelease, end, left, no_button))
        self.assertTrue(self.viewer.isVisible())
        self.assertEqual(rejected.count(), 0)

        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonPress, start, left, left))
        self.assertTrue(self.send_mouse(QEvent.Type.MouseButtonRelease, start, left, no_button))
        self.assertEqual(rejected.count(), 1)
        self.assertFalse(self.viewer.isVisible())
