"""Test popover placement, anchor identity, and ownership transitions.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint
from PySide6.QtWidgets import QApplication, QDialog, QWidget

# Exercise the placement helper's supported arrow-free widget path directly.
# noinspection PyProtectedMember
from src.gui.common.widgets.anchoring import (
    _show_placed_popover,
    AnchoredPopoverHandle,
    PopoverPlacement,
    show_anchored_popover,
    show_top_left_anchored_popover,
)
from src.gui.common.widgets.popover import PopoverBase


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TestPopoverPlacement(unittest.TestCase):
    """Keep popovers inside their owner and point toward the intended anchor."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep a GUI application alive for the positioned widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a visible owner and fixed-size popover for exact geometry checks."""
        self.owner = QWidget()
        self.owner.resize(800, 600)
        self.owner.show()
        self.addCleanup(self.cleanup_widgets)
        self.anchor = QWidget(self.owner)
        self.anchor.setGeometry(500, 70, 100, 30)
        self.popover = PopoverBase(self.owner)
        self.popover.setFixedSize(200, 120)

    def cleanup_widgets(self) -> None:
        """Delete owned widgets and process deferred popover destruction."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_default_position_points_from_right_side_of_popover(self) -> None:
        """Position below the anchor with the default two-pixel gap."""
        self.assertIs(show_anchored_popover(self.owner, self.popover, self.anchor), self.popover)
        self.assertEqual(self.popover.pos(), QPoint(392, 102))
        self.assertEqual(self.popover._arrow_tip_x, 158)
        self.assertTrue(self.popover.isVisible())

    def test_top_left_position_points_from_left_side_without_gap(self) -> None:
        """The left-arrow variant uses its own alignment and no vertical gap."""
        self.assertIs(show_top_left_anchored_popover(self.owner, self.popover, self.anchor), self.popover)
        self.assertEqual(self.popover.pos(), QPoint(508, 100))
        self.assertEqual(self.popover._arrow_tip_x, 42)
        self.assertTrue(self.popover.isVisible())

    def test_nested_anchor_uses_owner_coordinates(self) -> None:
        """Different immediate parents must not shift the popover to another anchor."""
        container = QWidget(self.owner)
        container.setGeometry(100, 50, 600, 400)
        self.anchor.setParent(container)
        self.anchor.setGeometry(350, 20, 100, 30)
        show_top_left_anchored_popover(self.owner, self.popover, self.anchor)
        self.assertEqual(self.popover.pos(), QPoint(458, 100))
        self.assertEqual(self.popover._arrow_tip_x, 42)

    def test_edges_clamp_position_and_arrow(self) -> None:
        """Keep the bubble in bounds even when its preferred alignment cannot fit."""
        cases = ((QPoint(10, 10), QPoint(8, 32), 22),
                 (QPoint(780, 570), QPoint(592, 472), 178))
        for anchor_position, expected_position, arrow_x in cases:
            with self.subTest(anchor_position=anchor_position):
                self.anchor.setGeometry(anchor_position.x(), anchor_position.y(), 20, 20)
                show_anchored_popover(self.owner, self.popover, self.anchor)
                self.assertEqual(self.popover.pos(), expected_position)
                self.assertEqual(self.popover._arrow_tip_x, arrow_x)
                self.assertTrue(self.owner.rect().contains(self.popover.geometry()))

    def test_popover_larger_than_owner_retains_minimum_margins(self) -> None:
        """Preserve current overflow behavior when a resized owner cannot fit the bubble."""
        self.owner.resize(100, 80)
        show_anchored_popover(self.owner, self.popover, self.anchor)
        self.assertEqual(self.popover.pos(), QPoint(8, 8))
        self.assertEqual((self.popover.width(), self.popover.height()), (200, 120))
        self.assertTrue(self.popover.isVisible())

    def test_plain_widget_placement_needs_no_arrow_interface(self) -> None:
        """The final placement step can show widgets that do not render an arrow."""
        widget = QWidget(self.owner)
        widget.setFixedSize(100, 80)
        _show_placed_popover(widget, PopoverPlacement(QPoint(30, 40), 50))
        self.assertEqual(widget.pos(), QPoint(30, 40))
        self.assertTrue(widget.isVisible())


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

class TestAnchoredPopoverHandle(unittest.TestCase):
    """Protect the active popover from stale callbacks and mismatched anchors."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep Qt running so dialogs can report when they open or finish."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create distinct anchors, dialogs, and observable callback boundaries."""
        self.owner = QWidget()
        self.owner.resize(800, 600)
        self.owner.show()
        self.addCleanup(self.cleanup_widgets)
        self.alice_anchor = QWidget(self.owner)
        self.alice_anchor.setGeometry(500, 70, 100, 30)
        self.bob_anchor = QWidget(self.owner)
        self.bob_anchor.setGeometry(500, 170, 100, 30)
        self.alice_popover = QDialog(self.owner)
        self.bob_popover = QDialog(self.owner)
        self.positioner = Mock(side_effect=lambda popover, _anchor: popover.show() or popover)
        self.cleared = Mock()
        self.handle = AnchoredPopoverHandle(self.owner, self.positioner, self.cleared)

    def cleanup_widgets(self) -> None:
        """Release the active surface before deleting its owner."""
        self.handle.close()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_initial_state_performs_no_positioning_or_clear_callback(self) -> None:
        """A newly created handle must not trigger workflow actions."""
        self.assertIsNone(self.handle.popover)
        self.assertFalse(self.handle.is_open())
        self.assertFalse(self.handle.is_open_for(self.alice_anchor))
        self.handle.position()
        self.handle.close()
        self.positioner.assert_not_called()
        self.cleared.assert_not_called()

    def test_open_retains_exact_popover_and_anchor(self) -> None:
        """Opening Bob's surface must not associate it with Alice's anchor."""
        self.assertIs(self.handle.open(self.bob_popover, self.bob_anchor), self.bob_popover)
        self.assertIs(self.handle.popover, self.bob_popover)
        self.assertTrue(self.handle.is_open())
        self.assertTrue(self.handle.is_open_for(self.bob_anchor))
        self.assertFalse(self.handle.is_open_for(self.alice_anchor))
        self.assertTrue(self.bob_popover.isVisible())
        self.positioner.assert_called_once_with(self.bob_popover, self.bob_anchor)
        self.cleared.assert_not_called()

    def test_position_reuses_current_popover_and_anchor(self) -> None:
        """Reposition the currently owned surface after an owner layout change."""
        self.handle.open(self.bob_popover, self.bob_anchor)
        self.positioner.reset_mock()
        self.handle.position()
        self.positioner.assert_called_once_with(self.bob_popover, self.bob_anchor)
        self.cleared.assert_not_called()

    def test_replacement_closes_old_surface_and_ignores_its_late_signal(self) -> None:
        """An old dialog's delayed finished signal cannot clear the new dialog."""
        self.handle.open(self.alice_popover, self.alice_anchor)
        self.handle.open(self.bob_popover, self.bob_anchor)
        self.assertFalse(self.alice_popover.isVisible())
        self.assertTrue(self.bob_popover.isVisible())
        self.cleared.assert_called_once_with(self.alice_popover)
        self.alice_popover.finished.emit(int(QDialog.DialogCode.Rejected))
        self.assertIs(self.handle.popover, self.bob_popover)
        self.assertTrue(self.handle.is_open_for(self.bob_anchor))
        self.cleared.assert_called_once_with(self.alice_popover)

    def test_close_clears_state_before_callback_and_notifies_once(self) -> None:
        """The callback and synchronous finished signal must see released ownership."""
        states = []
        self.cleared.side_effect = lambda popover: states.append(
            (popover, self.handle.popover, self.handle.is_open_for(self.alice_anchor)))
        self.handle.open(self.alice_popover, self.alice_anchor)
        self.handle.close()
        self.handle.close()
        self.assertEqual(states, [(self.alice_popover, None, False)])
        self.cleared.assert_called_once_with(self.alice_popover)
        self.assertFalse(self.alice_popover.isVisible())
        self.assertFalse(self.handle.is_open())

    def test_dialog_outcomes_release_the_matching_surface(self) -> None:
        """Both acceptance and rejection must release the dialog exactly once."""
        for outcome in ('accept', 'reject'):
            with self.subTest(outcome=outcome):
                self.cleared.reset_mock()
                self.handle.open(self.alice_popover, self.alice_anchor)
                getattr(self.alice_popover, outcome)()
                self.assertIsNone(self.handle.popover)
                self.cleared.assert_called_once_with(self.alice_popover)

    def test_popover_dismissal_releases_ownership_before_deferred_deletion(self) -> None:
        """PopoverBase's finished signal clears the handle before Qt deletes it."""
        popover = PopoverBase(self.owner)
        self.handle.open(popover, self.alice_anchor)
        popover.dismiss()
        self.assertIsNone(self.handle.popover)
        self.cleared.assert_called_once_with(popover)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.handle.position()
        self.handle.close()
        self.cleared.assert_called_once_with(popover)

    def test_toggle_same_anchor_closes_without_constructing_another_surface(self) -> None:
        """Toggling Alice's open surface must not call its factory again."""
        factory = Mock(return_value=self.alice_popover)
        self.assertIs(self.handle.toggle(factory, self.alice_anchor), self.alice_popover)
        self.assertIsNone(self.handle.toggle(factory, self.alice_anchor))
        factory.assert_called_once_with()
        self.cleared.assert_called_once_with(self.alice_popover)
        self.assertFalse(self.handle.is_open())

    def test_toggle_another_anchor_replaces_surface(self) -> None:
        """Toggling Bob must replace Alice, rather than close the handle as a match."""
        self.handle.open(self.alice_popover, self.alice_anchor)
        factory = Mock(return_value=self.bob_popover)
        self.assertIs(self.handle.toggle(factory, self.bob_anchor), self.bob_popover)
        factory.assert_called_once_with()
        self.assertIs(self.handle.popover, self.bob_popover)
        self.assertTrue(self.handle.is_open_for(self.bob_anchor))
        self.cleared.assert_called_once_with(self.alice_popover)

    def test_default_positioner_and_optional_callback(self) -> None:
        """The default handle positions a real popover and closes without a callback."""
        handle = AnchoredPopoverHandle(self.owner)
        self.addCleanup(handle.close)
        popover = PopoverBase(self.owner)
        popover.setFixedSize(200, 120)
        handle.open(popover, self.alice_anchor)
        self.assertEqual(popover.pos(), QPoint(392, 102))
        self.assertTrue(popover.isVisible())
        handle.close()
        self.assertIsNone(handle.popover)

    def test_plain_widget_can_be_owned_without_finished_signal(self) -> None:
        """A custom-positioned QWidget can be released by explicitly closing its handle."""
        widget = QWidget(self.owner)
        self.handle.open(widget, self.bob_anchor)
        self.assertIs(self.handle.popover, widget)
        self.assertTrue(widget.isVisible())
        self.handle.close()
        self.assertFalse(widget.isVisible())
        self.cleared.assert_called_once_with(widget)


if __name__ == '__main__':
    unittest.main()
