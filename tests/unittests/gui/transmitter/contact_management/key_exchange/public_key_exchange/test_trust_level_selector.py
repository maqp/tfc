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

import unittest

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, QSize, Qt
from PySide6.QtGui import QColor, QMouseEvent, QWheelEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.backend.transmitter.key_exchanges.key_trust_level import (
    KEX_STATUS_DISPLAY_NAMES,
    PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
    TRUST_LEVEL_EXPLANATIONS,
    TrustLevel,
)
from src.gui.common.theme.colors import accent_palette
from src.gui.transmitter.common import trust_level_color
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.trust_level_selector import TrustLevelSelector, TrustLevelSlider
from src.gui.transmitter.statics import PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS, PSK_TRUST_LEVEL_TOOLTIPS


class TestTrustLevelSelector(unittest.TestCase):
    """Keep allowed trust levels, status text and explanations paired through real input."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for custom painting and input events."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Give tooltips a bounded real application surface."""
        self.owner = QWidget()
        self.owner.resize(700, 600)
        self.owner.show()

    def tearDown(self) -> None:
        """Delete all owner-bound controls and explanations."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_handle_painting_is_bounded_and_uses_current_and_pressed_accents(self) -> None:
        """Paint both endpoints completely inside the widget, with deliberate drag feedback."""
        slider = TrustLevelSlider('#5798e8')
        slider.setParent(self.owner)
        slider.resize(200, 26)
        slider.show()
        self.assertEqual(slider.sizeHint(), QSize(160, 26))
        self.assertEqual(slider.minimumSizeHint(), QSize(60, 26))
        self.assertEqual(slider.accessibleName(), 'Trust level')
        self.assertEqual(slider.focusPolicy(), Qt.FocusPolicy.StrongFocus)
        for value in (0, 10):
            with self.subTest(value=value):
                slider.set_value(value)
                handle = slider.handle_rect()
                self.assertGreaterEqual(handle.left(), 0)
                self.assertLessEqual(handle.right(), slider.width())
                self.assertGreaterEqual(handle.top(), 0)
                self.assertLessEqual(handle.bottom(), slider.height())
                image = slider.grab().toImage()
                ratio = image.devicePixelRatio()
                center = handle.center()
                self.assertEqual(image.pixelColor(round(center.x() * ratio), round(center.y() * ratio)),
                                 QColor(accent_palette('#5798e8')[0]))
        slider.set_accent_color('#b77cda')
        QTest.mousePress(slider, Qt.MouseButton.LeftButton, pos=QPoint(100, 13))
        image = slider.grab().toImage()
        center = slider.handle_rect().center()
        ratio = image.devicePixelRatio()
        self.assertEqual(image.pixelColor(round(center.x() * ratio), round(center.y() * ratio)),
                         QColor(accent_palette('#b77cda')[1]))
        QTest.mouseRelease(slider, Qt.MouseButton.LeftButton)

    def test_summary_layout_and_literal_custom_explanations(self) -> None:
        """Render custom text literally and keep compact PSK summaries distinct from wrapped public-key summaries."""
        for centered in (False, True):
            with self.subTest(centered=centered):
                selector = TrustLevelSelector(TrustLevel.LEVEL_3, PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
                                              label_prefix='<b>Alice</b>: ', center_summary=centered,
                                              tooltip_by_level={level: '<i>explanation</i>' for level in TrustLevel},
                                              tooltip_parent=self.owner)
                selector.setParent(self.owner)
                self.assertEqual(selector._label.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(selector._tooltip.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(selector._label.text(), '<b>Alice</b>: Unencrypted call')
                self.assertEqual(selector._tooltip.text(), '<i>explanation</i>')
                self.assertEqual(selector._label.wordWrap(), not centered)
                summary_lines = 1 if centered else 2
                self.assertEqual(selector._label.minimumHeight(), selector.fontMetrics().lineSpacing() * summary_lines + 4)
                self.assertEqual(selector._number.width(), 48)
                self.assertTrue(selector._tooltip.isHidden())
                selector.set_accent_color('#b77cda')
                self.assertEqual(selector._slider._accent, accent_palette('#b77cda')[0])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         GUI interaction / state                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_slider_range_keyboard_and_signal_multiplicity(self) -> None:
        """Clamp range changes and emit exactly once for each actual keyboard value transition."""
        slider = TrustLevelSlider()
        slider.setParent(self.owner)
        slider.show()
        spy = QSignalSpy(slider.value_changed)
        slider.set_range(4, -1)
        self.assertEqual((slider.minimum(), slider.maximum()), (-1, 4))
        for key, expected in ((Qt.Key.Key_Right, 1), (Qt.Key.Key_Up, 2), (Qt.Key.Key_Left, 1),
                              (Qt.Key.Key_Down, 0), (Qt.Key.Key_End, 4), (Qt.Key.Key_Home, -1)):
            QTest.keyClick(slider, key)
            self.assertEqual(slider.value(), expected)
        self.assertEqual([spy.at(index)[0] for index in range(spy.count())], [1, 2, 1, 0, 4, -1])
        QTest.keyClick(slider, Qt.Key.Key_Home)
        QTest.keyClick(slider, Qt.Key.Key_A)
        slider.set_value(-200)
        self.assertEqual(spy.count(), 6)
        slider.set_minimum(1)
        slider.set_maximum(3)
        slider.set_value(100)
        self.assertEqual((slider.minimum(), slider.maximum(), slider.value()), (1, 3, 3))
        self.assertEqual(spy.count(), 8)

    def test_primary_drag_clamps_and_other_pointer_events_leave_value_unchanged(self) -> None:
        """Only a held primary pointer changes trust; secondary buttons and wheel input are ignored."""
        slider = TrustLevelSlider()
        slider.setParent(self.owner)
        slider.resize(200, 26)
        slider.show()
        spy = QSignalSpy(slider.value_changed)
        for event_type in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease):
            event = QMouseEvent(event_type, QPointF(100, 13), QPointF(100, 13),
                                Qt.MouseButton.RightButton, Qt.MouseButton.RightButton, Qt.KeyboardModifier.NoModifier)
            QCoreApplication.sendEvent(slider, event)
        move = QMouseEvent(QEvent.Type.MouseMove, QPointF(190, 13), QPointF(190, 13),
                           Qt.MouseButton.NoButton, Qt.MouseButton.RightButton, Qt.KeyboardModifier.NoModifier)
        QCoreApplication.sendEvent(slider, move)
        wheel = QWheelEvent(QPointF(100, 13), QPointF(100, 13), QPoint(), QPoint(0, 120),
                            Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
        QCoreApplication.sendEvent(slider, wheel)
        self.assertFalse(wheel.isAccepted())
        self.assertEqual(spy.count(), 0)
        QTest.mousePress(slider, Qt.MouseButton.LeftButton, pos=QPoint(100, 13))
        self.assertEqual(slider.value(), 5)
        drag = QMouseEvent(QEvent.Type.MouseMove, QPointF(400, 13), QPointF(400, 13),
                           Qt.MouseButton.NoButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
        QCoreApplication.sendEvent(slider, drag)
        self.assertEqual(slider.value(), 10)
        QTest.mouseRelease(slider, Qt.MouseButton.LeftButton)
        self.assertEqual(spy.count(), 2)
        self.assertFalse(slider._pressed)

    def test_collapsed_range_and_narrow_track_select_the_only_available_position(self) -> None:
        """A single-value range and a narrow widget never divide by zero or escape their range."""
        slider = TrustLevelSlider()
        slider.setParent(self.owner)
        slider.resize(200, 26)
        slider.set_range(3, 3)
        self.assertEqual(slider.handle_rect().center().x(), 10)
        QTest.mouseClick(slider, Qt.MouseButton.LeftButton, pos=QPoint(100, 13))
        self.assertEqual(slider.value(), 3)
        slider.set_range(0, 10)
        slider.resize(16, 26)
        QTest.mouseClick(slider, Qt.MouseButton.LeftButton, pos=QPoint(8, 13))
        self.assertEqual(slider.value(), 0)
        self.assertEqual(slider.groove_rect().width(), 0)

    def test_tooltip_hover_click_hide_and_bounded_placement(self) -> None:
        """Show explanations for both summary fields and hide them on leaving, clicking or hiding the selector."""
        selector = TrustLevelSelector(TrustLevel.LEVEL_3, PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
                                      tooltip_parent=self.owner)
        selector.setParent(self.owner)
        selector.resize(300, 100)
        selector.move(390, 400)
        selector.show()
        QApplication.processEvents()
        for anchor in (selector._number, selector._label):
            QCoreApplication.sendEvent(anchor, QEvent(QEvent.Type.Enter))
            self.assertFalse(selector._tooltip.isHidden())
            self.assertEqual(selector._tooltip.text(), TRUST_LEVEL_EXPLANATIONS[TrustLevel.LEVEL_3])
            self.assertGreaterEqual(selector._tooltip.x(), 8)
            self.assertLessEqual(selector._tooltip.geometry().right(), self.owner.rect().right() - 8)
            self.assertLess(selector._tooltip.y(), selector.y())
            QCoreApplication.sendEvent(anchor, QEvent(QEvent.Type.Leave))
            self.assertTrue(selector._tooltip.isHidden())
        selector.move(10, 0)
        QCoreApplication.sendEvent(selector._number, QEvent(QEvent.Type.Enter))
        self.assertGreaterEqual(selector._tooltip.y(), selector._number.height())
        QTest.mouseClick(selector._number, Qt.MouseButton.LeftButton)
        self.assertTrue(selector._tooltip.isHidden())
        QCoreApplication.sendEvent(selector._number, QEvent(QEvent.Type.Enter))
        selector.hide()
        self.assertTrue(selector._tooltip.isHidden())
        selector.installEventFilter(selector)
        QCoreApplication.sendEvent(selector, QEvent(QEvent.Type.Enter))

    def test_empty_explanation_and_selector_owned_tooltip_lifetime(self) -> None:
        """An intentionally empty explanation remains hidden and external tooltip ownership ends with the selector."""
        selector = TrustLevelSelector(TrustLevel.TOFU, PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
                                      tooltip_by_level={level: '' for level in TrustLevel})
        selector.setParent(self.owner)
        selector.show()
        QCoreApplication.sendEvent(selector._label, QEvent(QEvent.Type.Enter))
        self.assertTrue(selector._tooltip.isHidden())
        self.assertIs(selector._tooltip.parentWidget(), selector)
        external = TrustLevelSelector(TrustLevel.LEVEL_1, PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS,
                                      tooltip_parent=self.owner)
        external.setParent(self.owner)
        tooltip = external._tooltip
        destroyed = QSignalSpy(tooltip.destroyed)
        external.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(destroyed.count(), 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Backend-defined trust presentation                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_each_public_key_level_keeps_number_status_explanation_and_color_paired(self) -> None:
        """Show the status for each trust level independently of the other selectors."""
        first = TrustLevelSelector(TrustLevel.COMPROMISED, PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
                                   tooltip_parent=self.owner)
        second = TrustLevelSelector(TrustLevel.FACE_TO_FACE, PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS,
                                    tooltip_parent=self.owner)
        first.setParent(self.owner)
        second.setParent(self.owner)
        for level, status in PUB_KEY_TRUST_LEVEL_TO_KEX_STATUS.items():
            with self.subTest(level=level):
                first._slider.set_value(int(level))
                self.assertEqual(first.trust_level, level)
                self.assertEqual(first._number.text(), str(int(level)))
                self.assertEqual(first._label.text(), f'Trust level: {KEX_STATUS_DISPLAY_NAMES[status]}')
                self.assertEqual(first._tooltip.text(), TRUST_LEVEL_EXPLANATIONS[level])
                self.assertIn(trust_level_color(level), first._number.styleSheet())
                self.assertEqual(second.trust_level, TrustLevel.FACE_TO_FACE)
                self.assertEqual(second._tooltip.text(), TRUST_LEVEL_EXPLANATIONS[TrustLevel.FACE_TO_FACE])

    def test_psk_selector_snaps_to_allowed_levels_without_signal_recursion(self) -> None:
        """Only PSK authentication levels are selectable and ties choose the lower allowed level."""
        selector = TrustLevelSelector(TrustLevel.COMPROMISED, PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS,
                                      label_prefix='', tooltip_by_level=PSK_TRUST_LEVEL_TOOLTIPS,
                                      center_summary=True, tooltip_parent=self.owner)
        selector.setParent(self.owner)
        self.assertEqual(selector.trust_level, TrustLevel.LEVEL_1)
        spy = QSignalSpy(selector._slider.value_changed)
        for requested, expected in ((2, TrustLevel.LEVEL_1), (5, TrustLevel.LEVEL_3),
                                    (7, TrustLevel.FACE_TO_FACE), (9, TrustLevel.FACE_TO_FACE)):
            with self.subTest(requested=requested):
                selector._slider.set_value(requested)
                self.assertEqual(selector.trust_level, expected)
                self.assertEqual(selector._slider.value(), int(expected))
                status = PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS[expected]
                self.assertEqual(selector._label.text(), KEX_STATUS_DISPLAY_NAMES[status])
                self.assertEqual(selector._tooltip.text(), PSK_TRUST_LEVEL_TOOLTIPS[expected])
        self.assertEqual(spy.count(), 4)
        selector._slider.blockSignals(True)
        selector._set_trust_level(TrustLevel.LEVEL_3)
        self.assertTrue(selector._slider.signalsBlocked())
        selector._slider.blockSignals(False)
        self.assertEqual(spy.count(), 4)


if __name__ == '__main__':
    unittest.main()
