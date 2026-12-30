"""Test bubble geometry and dialog-like popover outcomes.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QDialog, QWidget
from shiboken6 import isValid

from src.gui.common.widgets.popover import PopoverBase


class TestPopover(unittest.TestCase):
    """Exercise painted popovers and observe their public dialog signals."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the application alive throughout widget destruction."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own each surface in a separate window."""
        self.owner = QWidget()
        self.addCleanup(self.cleanup_widgets)

    def cleanup_widgets(self) -> None:
        """Flush popover deletion without leaving widgets in later tests."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_shell_preserves_optional_metadata_and_transparency(self) -> None:
        """Callers can opt out of transparency without changing initial rejection."""
        default = PopoverBase(self.owner)
        named = PopoverBase(self.owner, title='Verify Bob', object_name='bobPopover', translucent=False)
        self.assertEqual(default.windowTitle(), '')
        self.assertEqual(default.objectName(), '')
        self.assertTrue(default.testAttribute(Qt.WidgetAttribute.WA_TranslucentBackground))
        self.assertFalse(default.autoFillBackground())
        self.assertEqual(named.windowTitle(), 'Verify Bob')
        self.assertEqual(named.objectName(), 'bobPopover')
        self.assertFalse(named.testAttribute(Qt.WidgetAttribute.WA_TranslucentBackground))
        self.assertEqual(default.result(), QDialog.DialogCode.Rejected)
        self.assertEqual(named.result(), QDialog.DialogCode.Rejected)
        self.assertEqual(default.preferred_arrow_x(), default.ARROW_MARGIN)

    def test_bubble_paints_only_configured_arrow_edge(self) -> None:
        """Top, bottom, and arrowless shells reserve the correct transparent strip."""
        for edge in ('top', 'bottom', 'none'):
            with self.subTest(edge=edge):
                surface = PopoverBase(self.owner, arrow_tip_x=80)
                surface.ARROW_EDGE = edge
                surface.resize(160, 100)
                image = surface.grab().toImage()
                background = QColor(surface.BUBBLE_BACKGROUND)
                self.assertEqual(image.pixelColor(80, 50), background)
                self.assertEqual(image.pixelColor(80, 3), background)
                self.assertEqual(image.pixelColor(80, 96), background)
                self.assertEqual(image.pixelColor(15, 3).alpha() == 0, edge == 'top')
                self.assertEqual(image.pixelColor(15, 96).alpha() == 0, edge == 'bottom')
                self.assertEqual(image.pixelColor(0, 0).alpha(), 0)

    def test_bordered_shell_covers_arrow_seam_without_losing_border(self) -> None:
        """Bordered notices must draw a continuous filled arrow/body join."""
        for edge in ('top', 'bottom', 'none'):
            with self.subTest(edge=edge):
                surface = PopoverBase(self.owner, arrow_tip_x=80)
                surface.ARROW_EDGE = edge
                surface.BUBBLE_BORDER = '#ff0000'
                surface.DRAW_ARROW_JOIN = True
                surface.resize(160, 100)
                image = surface.grab().toImage()
                join_y = surface.ARROW_HEIGHT if edge == 'top' else 100 - surface.ARROW_HEIGHT
                self.assertEqual(image.pixelColor(80, join_y), QColor(surface.BUBBLE_BACKGROUND))
                self.assertGreater(image.pixelColor(0, 50).red(), image.pixelColor(0, 50).green())

    def test_arrow_position_clamps_to_shell_and_updates_rendering(self) -> None:
        """An anchor beyond either side must not place the arrow outside the bubble."""
        surface = PopoverBase(self.owner)
        surface.resize(160, 100)
        for requested, expected in ((-50, 22), (500, 138), (75, 75)):
            with self.subTest(requested=requested):
                surface.set_arrow_tip_x(requested)
                image = surface.grab().toImage()
                self.assertEqual(image.pixelColor(expected, 3), QColor(surface.BUBBLE_BACKGROUND))
                self.assertEqual(image.pixelColor(80 if expected != 75 else 40, 3).alpha(), 0)

    def test_left_arrow_centers_by_default_and_tracks_vertical_anchor(self) -> None:
        """Paint a left-facing pointer with a continuous bordered seam."""
        surface = PopoverBase(self.owner)
        surface.ARROW_EDGE = 'left'
        surface.BUBBLE_BORDER = '#ff0000'
        surface.DRAW_ARROW_JOIN = True
        surface.resize(160, 100)
        background = QColor(surface.BUBBLE_BACKGROUND)

        image = surface.grab().toImage()
        self.assertEqual(image.pixelColor(4, 50), background)
        self.assertEqual(image.pixelColor(4, 25).alpha(), 0)
        for requested, expected in ((-50, 22), (500, 78), (35, 35)):
            with self.subTest(requested=requested):
                surface.set_arrow_tip_y(requested)
                image = surface.grab().toImage()
                self.assertEqual(image.pixelColor(4, expected), background)
                self.assertEqual(image.pixelColor(surface.ARROW_HEIGHT, expected), background)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_explicit_outcomes_emit_once_before_finished(self) -> None:
        """Acceptance and rejection remain distinct and cannot double-submit a workflow."""
        for operation, outcome, result in (('accept', 'accepted', QDialog.DialogCode.Accepted),
                                           ('reject', 'rejected', QDialog.DialogCode.Rejected)):
            with self.subTest(operation=operation):
                surface = PopoverBase(self.owner)
                surface.EMIT_REJECTED_ON_CLOSE = True
                calls = []
                surface.accepted.connect(lambda: calls.append('accepted'))
                surface.rejected.connect(lambda: calls.append('rejected'))
                surface.finished.connect(lambda code: calls.append(code))
                getattr(surface, operation)()
                getattr(surface, operation)()
                self.assertEqual(calls, [outcome, int(result)])
                self.assertEqual(surface.result(), result)
                self.assertFalse(surface.isVisible())
                QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
                self.assertFalse(isValid(surface))

    def test_close_rejects_only_when_requested_by_workflow(self) -> None:
        """Window closure cancels confirmation workflows but stays silent for plain feedback."""
        for reject_on_close in (False, True):
            with self.subTest(reject_on_close=reject_on_close):
                surface = PopoverBase(self.owner)
                surface.EMIT_REJECTED_ON_CLOSE = reject_on_close
                accepted = QSignalSpy(surface.accepted)
                rejected = QSignalSpy(surface.rejected)
                finished = QSignalSpy(surface.finished)
                surface.close()
                self.assertEqual(accepted.count(), 0)
                self.assertEqual(rejected.count(), int(reject_on_close))
                self.assertEqual(finished.count(), 1)
                self.assertEqual(finished.at(0), [int(QDialog.DialogCode.Rejected)])

    def test_dismiss_never_emits_cancellation_or_acceptance(self) -> None:
        """Timed feedback dismissal must not reach an action's outcome handler."""
        surface = PopoverBase(self.owner)
        surface.EMIT_REJECTED_ON_CLOSE = True
        accepted = QSignalSpy(surface.accepted)
        rejected = QSignalSpy(surface.rejected)
        finished = QSignalSpy(surface.finished)
        surface.dismiss()
        surface.close()
        self.assertEqual(accepted.count(), 0)
        self.assertEqual(rejected.count(), 0)
        self.assertEqual(finished.count(), 1)
        self.assertEqual(finished.at(0), [int(QDialog.DialogCode.Rejected)])

    def test_outcome_handler_can_close_surface_without_duplicate_signals(self) -> None:
        """Synchronous workflow teardown must not emit rejection after acceptance."""
        surface = PopoverBase(self.owner)
        surface.EMIT_REJECTED_ON_CLOSE = True
        accepted = QSignalSpy(surface.accepted)
        rejected = QSignalSpy(surface.rejected)
        finished = QSignalSpy(surface.finished)
        surface.accepted.connect(surface.close)
        surface.accept()
        self.assertEqual(accepted.count(), 1)
        self.assertEqual(rejected.count(), 0)
        self.assertEqual(finished.count(), 1)
        self.assertEqual(finished.at(0), [int(QDialog.DialogCode.Accepted)])


if __name__ == '__main__':
    unittest.main()
