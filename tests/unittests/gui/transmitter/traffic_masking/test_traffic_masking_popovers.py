"""Test Traffic Masking confirmations and ownership of pending confirmation surfaces."""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QColor
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.gui.common.theme.colors import BUTTON_CANVAS, DANGER, DANGER_HIGHLIGHT
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.buttons import ActionButton
from src.gui.transmitter.traffic_masking.traffic_masking_popovers import (
    TrafficMaskedFileConfirmationPopover,
    TrafficMaskingConfirmationPopover,
    TrafficMaskingPopover,
)


class TestTrafficMaskingPopovers(unittest.TestCase):
    """Display exact warning/estimate text and signal explicit outcomes without performing backend actions."""

    app: QCoreApplication

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for real confirmation buttons."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own all test confirmations in one disposable page."""
        self.owner = QWidget()
        self.controller = TrafficMaskingPopover()

    def tearDown(self) -> None:
        """Delete pending and completed confirmation widgets."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_warning_text_is_literal_and_danger_style_follows_requested_action(self) -> None:
        """A recipient name containing markup cannot reformat confirmation copy or remove the action's severity."""
        for role, variant in (('neutralAction', None), ('danger', None), ('neutralAction', 'danger')):
            with self.subTest(role=role, variant=variant):
                popover = TrafficMaskingConfirmationPopover(self.owner, '<b>Enable masking</b>',
                                                            'Target: <i>Alice</i>', 'Confirm', role, variant)
                labels = popover.findChildren(QLabel)
                self.assertEqual([label.text() for label in labels], ['<b>Enable masking</b>', 'Target: <i>Alice</i>'])
                self.assertTrue(all(label.textFormat() == Qt.TextFormat.PlainText for label in labels))
                action = next(button for button in popover.findChildren(ActionButton) if button.text() == 'Confirm')
                self.assertEqual(action.property('role'), role)
                self.assertEqual(action.property('variant'), variant)

    def test_disable_button_uses_the_theme_warning_colors(self) -> None:
        """Render the Disable button with gray idle, red hover, and light red pressed colors."""
        self.owner.resize(600, 400)
        apply_dark_theme(self.owner)
        popover = self.controller.open_confirmation(self.owner, 'Disable Traffic Masking', 'Current target',
                                                     'Disable', 'neutralAction', 'danger')
        self.owner.show()
        popover.show()
        QApplication.processEvents()
        buttons = {button.text(): button for button in popover.findChildren(ActionButton)}
        disable = buttons['Disable']

        for hovered, pressed, background in ((False, False, BUTTON_CANVAS),
                                              (True,  False, DANGER),
                                              (True,  True,  DANGER_HIGHLIGHT)):
            with self.subTest(hovered=hovered, pressed=pressed):
                QTest.mouseMove(disable if hovered else buttons['Cancel'])
                QApplication.processEvents()
                disable.setDown(pressed)
                image = disable.grab().toImage()
                x     = round(8 * image.devicePixelRatio())
                self.assertEqual(image.pixelColor(x, image.height() // 2), QColor(background))

    def test_file_confirmation_displays_exact_estimates_and_bottom_arrow(self) -> None:
        """The file prompt cannot swap packet count and delivery estimate or interpret estimate text as markup."""
        popover = TrafficMaskedFileConfirmationPopover(self.owner, 12345, '<b>0:03:42</b>')
        self.assertEqual(popover.packet_count_label.text(), 'Packets: 12,345')
        self.assertEqual(popover.delivery_time_label.text(), 'Estimated delivery time: <b>0:03:42</b>')
        self.assertEqual(popover.delivery_time_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(popover.ARROW_EDGE, 'bottom')
        self.assertEqual(popover._arrow_tip_x, popover.width() - popover.ARROW_MARGIN)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_confirmation_action_and_cancel_emit_their_own_outcome_once(self) -> None:
        """Only the requested action accepts, while Cancel rejects without acceptance."""
        for button_text, accepts in (('Confirm', True), ('Cancel', False)):
            with self.subTest(button=button_text):
                popover = TrafficMaskingConfirmationPopover(self.owner, 'Enable', 'Target Alice', 'Confirm')
                accepted, rejected = QSignalSpy(popover.accepted), QSignalSpy(popover.rejected)
                finished = QSignalSpy(popover.finished)
                button = next(button for button in popover.findChildren(ActionButton) if button.text() == button_text)
                button.click()
                self.assertEqual(accepted.count(), int(accepts))
                self.assertEqual(rejected.count(), int(not accepts))
                self.assertEqual(finished.count(), 1)

    def test_file_queue_and_cancel_emit_only_the_chosen_outcome(self) -> None:
        """Check that Queue accepts the attachment and Cancel rejects it."""
        for queue in (True, False):
            with self.subTest(queue=queue):
                popover = TrafficMaskedFileConfirmationPopover(self.owner, 37, '0:03:42')
                accepted, rejected = QSignalSpy(popover.accepted), QSignalSpy(popover.rejected)
                (popover.queue_button if queue else popover.cancel_button).click()
                self.assertEqual(accepted.count(), int(queue))
                self.assertEqual(rejected.count(), int(not queue))

    def test_controller_reuses_pending_confirmation_and_releases_it_after_completion(self) -> None:
        """Repeated requests preserve the first confirmation's identity and text until its own outcome."""
        self.assertIsNone(self.controller.confirmation_popover)
        first = self.controller.open_confirmation(self.owner, 'Enable Alice', 'Alice address', 'Enable', 'neutralAction')
        second = self.controller.open_confirmation(self.owner, 'Enable Bob', 'Bob address', 'Other', 'danger')
        self.assertIs(second, first)
        self.assertEqual(first.windowTitle(), 'Enable Alice')
        first.accept()
        self.assertIsNone(self.controller.confirmation_popover)
        replacement = self.controller.open_confirmation(self.owner, 'Disable', 'Current target', 'Disable', 'danger')
        self.controller.clear(first)
        self.assertIs(self.controller.confirmation_popover, replacement)

    def test_controller_dismisses_without_accepting_or_rejecting_and_can_be_called_when_empty(self) -> None:
        """Page cleanup closes a confirmation without making a Traffic Masking decision."""
        self.controller.dismiss()
        popover = self.controller.open_confirmation(self.owner, 'Enable', 'Alice', 'Enable', 'neutralAction')
        accepted, rejected = QSignalSpy(popover.accepted), QSignalSpy(popover.rejected)
        finished = QSignalSpy(popover.finished)
        self.controller.dismiss()
        self.assertEqual(accepted.count(), 0)
        self.assertEqual(rejected.count(), 0)
        self.assertEqual(finished.count(), 1)
        self.assertIsNone(self.controller.confirmation_popover)
        self.controller.dismiss()
