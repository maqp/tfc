"""Test Relay profile identity, account privacy and clipboard routing.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from typing import cast, ClassVar

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QSignalBlocker, Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QWidget

from src.backend.relay.entities import RelayProfile
from src.gui.common.theme.colors import accent_palette, BUTTON_CANVAS, DANGER, TEXT_NORMAL
from src.gui.common.theme.dark_theme import build_dark_stylesheet
from src.gui.relay.main_window.address_panel import AddressRevealPopover, RelayAddressPanel, RelayProfileTabBar


class TestRelayProfileTabBar(unittest.TestCase):
    """Use real selection signals with distinct accounts sharing their display prefix."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for real profile rails."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prepare overlapping short addresses with distinct full identities and confirmation codes."""
        self.tabs = RelayProfileTabBar()
        self.tabs.resize(800, 40)
        self.tabs.show()
        self.alice = RelayProfile('aaaaa' + 'b' * 51, '123', True)
        self.bob = RelayProfile('aaaaa' + 'c' * 51, '456', False)
        self.changes = QSignalSpy(self.tabs.currentChanged)

    def tearDown(self) -> None:
        """Delete the rail and all of its dynamic selectors."""
        self.tabs.close()
        self.tabs.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_labels_reveal_only_short_addresses_and_online_state(self) -> None:
        """Identical labels still retain separate full account identities without exposing setup codes."""
        self.assertEqual(self.tabs.count(), 2)
        self.assertFalse(self.tabs.isTabVisible(self.tabs.FINGERPRINTS_INDEX))
        self.tabs.set_profiles((self.alice, self.bob), self.bob.address)
        self.assertEqual([self.tabs.tabText(i) for i in range(4)], ['Log', 'Fingerprints', 'U:aaaaa', 'U:aaaaa'])
        self.assertEqual([self.tabs.tabData(i) for i in (2, 3)], [self.alice.address, self.bob.address])
        self.assertEqual([self.tabs.tabToolTip(i) for i in (2, 3)], ['Online', 'Offline'])
        self.assertFalse(self.tabs.tabIcon(2).isNull())
        self.assertNotEqual(self.tabs.tabIcon(2).cacheKey(), self.tabs.tabIcon(3).cacheKey())
        for profile in (self.alice, self.bob):
            self.assertNotIn(profile.address, ' '.join(self.tabs.tabText(i) for i in range(4)))
            self.assertNotIn(profile.confirmation_code, ' '.join(self.tabs.tabToolTip(i) for i in range(4)))
        self.assertEqual(self.tabs.currentIndex(), self.tabs.LOG_INDEX)
        self.assertEqual(self.changes.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_snapshot_reordering_selects_full_address_without_emitting_backend_intent(self) -> None:
        """A selected profile follows its full UID through reordering; snapshot application emits no action."""
        self.tabs.set_profiles((self.alice, self.bob), self.alice.address)
        self.tabs.setCurrentIndex(2)
        self.assertEqual(self.changes.count(), 1)
        self.tabs.set_profiles((self.bob, self.alice), self.bob.address, {self.alice.address: 7, self.bob.address: 2}, (4, 3))
        self.assertEqual(self.tabs.currentIndex(), 2)
        self.assertEqual(self.tabs.tabData(2), self.bob.address)
        self.assertEqual(self.tabs.profile_index(self.bob.address), 2)
        self.assertEqual(self.tabs.profile_index(self.alice.address), 3)
        self.assertEqual(self.tabs.profile_index('unknown'), -1)
        self.assertEqual([self.tabs.tabText(i) for i in range(4)], ['Log (4)', 'Fingerprints (3)', 'U:aaaaa (2)', 'U:aaaaa (7)'])
        self.assertEqual(self.changes.count(), 1)
        self.assertFalse(self.tabs.signalsBlocked())

    def test_missing_selected_profile_falls_back_to_log_and_clears_stale_labels(self) -> None:
        """Deleting the selected account must not project its unread count or status onto another profile."""
        self.tabs.set_profiles((self.alice, self.bob), self.bob.address, {self.bob.address: 5})
        self.tabs.setCurrentIndex(3)
        self.tabs.set_profiles((self.alice,), self.bob.address, {self.bob.address: 5})
        self.assertEqual(self.tabs.currentIndex(), self.tabs.LOG_INDEX)
        self.assertEqual(self.tabs.count(), 3)
        self.assertEqual(self.tabs.tabText(2), 'U:aaaaa')
        self.assertEqual(self.tabs.profile_index(self.bob.address), -1)
        self.tabs.set_profiles((), '', global_unread=(0, 0))
        self.assertEqual(self.tabs.count(), 2)
        self.assertEqual(self.tabs.profile_index(self.alice.address), -1)
        self.assertEqual(self.tabs.tabText(0), 'Log')
        self.assertEqual(self.tabs.tabText(1), 'Fingerprints')

    def test_snapshot_preserves_global_selection_and_an_outer_signal_block(self) -> None:
        """Refreshing profile tabs must leave the chosen global view and caller's signal blocker intact."""
        self.tabs.set_fingerprints_available(True)
        self.tabs.setCurrentIndex(self.tabs.FINGERPRINTS_INDEX)
        before = self.changes.count()
        with QSignalBlocker(self.tabs):
            self.tabs.set_profiles((self.alice, self.bob), self.bob.address)
            self.assertTrue(self.tabs.signalsBlocked())
            self.assertEqual(self.tabs.currentIndex(), self.tabs.FINGERPRINTS_INDEX)
        self.assertFalse(self.tabs.signalsBlocked())
        self.assertEqual(self.changes.count(), before)
        self.tabs.setCurrentIndex(self.tabs.LOG_INDEX)
        self.tabs.set_profiles((self.bob,), self.bob.address)
        self.assertEqual(self.tabs.currentIndex(), self.tabs.LOG_INDEX)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_fingerprint_lifetime_hides_selector_and_moves_only_its_active_view_to_log(self) -> None:
        """Removing exports redirects an active Fingerprints view; profile selection remains untouched."""
        self.tabs.set_profiles((self.alice,), self.alice.address)
        self.tabs.set_fingerprints_available(True)
        self.assertTrue(self.tabs.isTabVisible(self.tabs.FINGERPRINTS_INDEX))
        self.tabs.setCurrentIndex(self.tabs.FINGERPRINTS_INDEX)
        self.tabs.set_fingerprints_available(False)
        self.assertEqual(self.tabs.currentIndex(), self.tabs.LOG_INDEX)
        self.assertFalse(self.tabs.isTabVisible(self.tabs.FINGERPRINTS_INDEX))
        self.tabs.setCurrentIndex(2)
        self.tabs.set_fingerprints_available(False)
        self.assertEqual(self.tabs.currentIndex(), 2)
        self.tabs.set_global_unread(0, 9)
        self.assertEqual(self.tabs.tabText(0), 'Log')
        self.assertEqual(self.tabs.tabText(1), 'Fingerprints (9)')


class TestRelayAddressPanel(unittest.TestCase):
    """Use real account fields, actions and clipboard without exposing another profile's address."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for clipboard ownership and real clicks."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Display a waiting account panel and preserve the existing clipboard for cleanup."""
        self.owner = QWidget()
        self.owner.resize(1100, 650)
        self.panel = RelayAddressPanel()
        self.panel.setParent(self.owner)
        self.panel.setGeometry(10, 10, 1080, 60)
        self.owner.show()
        self.app.processEvents()
        self.clipboard = QApplication.clipboard()
        self.previous_clipboard = self.clipboard.text()
        self.alice = 'a' * 56
        self.bob = 'b' * 56

    def tearDown(self) -> None:
        """Restore clipboard contents and delete the account widget graph."""
        self.clipboard.setText(self.previous_clipboard)
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def _confirmation(self) -> AddressRevealPopover:
        """Return the pending confirmation, failing if Show did not open it."""
        popover = self.panel._reveal_handle.popover
        assert isinstance(popover, AddressRevealPopover)
        return popover

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_waiting_state_has_no_address_and_disables_reveal_and_copy(self) -> None:
        """Unavailable addresses cannot be revealed or copied even when a stale action is delivered."""
        self.assertTrue(self.panel._address.isReadOnly())
        self.assertEqual(self.panel._address.text(), 'Waiting for Onion Service')
        self.assertEqual(self.panel._address.echoMode(), QLineEdit.EchoMode.Normal)
        self.assertEqual(self.panel._address.property('waiting'), 'true')
        self.assertFalse(self.panel._copy_button.isEnabled())
        self.assertFalse(self.panel._show_address_button.isEnabled())
        self.clipboard.setText('previous unrelated value')
        self.panel._show_address_button.clicked.emit()
        self.panel._copy_button.clicked.emit()
        self.panel._show_address()
        self.assertEqual(self.clipboard.text(), 'previous unrelated value')
        self.assertFalse(self.panel._address_visible)
        self.assertFalse(self.panel._reveal_handle.is_open())
        self.panel.set_address('')
        self.panel.hide_address()

    def test_confirmation_warning_and_buttons_follow_the_theme(self) -> None:
        """Keep white text and borderless buttons with the theme's interaction colors."""
        accent = '#7356c4'
        self.owner.setStyleSheet(build_dark_stylesheet(accent))
        self.panel.set_address(self.alice)
        self.panel._show_address_button.click()
        self.app.processEvents()
        popover = self._confirmation()
        labels  = popover.findChildren(QLabel)
        self.assertEqual([label.text() for label in labels],
                         ['Really show this address?',
                          "Make sure you're not streaming / sharing your desktop first."])
        for label in labels:
            self.assertTrue(label.font().bold())
            self.assertTrue(label.wordWrap())
            self.assertEqual(label.palette().color(QPalette.ColorRole.WindowText), QColor(TEXT_NORMAL))
        self.assertEqual(popover.cancel_button.text(), 'Cancel')
        self.assertEqual(popover.show_button.text(), 'Show')
        self.assertEqual(popover.cancel_button.palette().color(QPalette.ColorRole.Button), QColor(BUTTON_CANVAS))
        self.assertEqual(popover.show_button.palette().color(QPalette.ColorRole.Button), QColor(DANGER))
        self.assertIs(QApplication.focusWidget(), popover.cancel_button)
        self.assertFalse(self.panel._address_visible)

        for button, background in ((popover.cancel_button, BUTTON_CANVAS), (popover.show_button, DANGER)):
            self.assertEqual(button.palette().color(QPalette.ColorRole.ButtonText), QColor(TEXT_NORMAL))
            # The top-center pixel would contain the outline if a border were drawn.
            self.assertEqual(button.grab().toImage().pixelColor(button.width() // 2, 0), QColor(background))

        cancel    = popover.cancel_button
        highlight = accent_palette(accent)[1]
        QTest.mouseMove(cancel, cancel.rect().center())
        self.app.processEvents()
        self.assertEqual(cancel.grab().toImage().pixelColor(cancel.width() // 2, 0), QColor(accent))
        self.assertEqual(cancel.palette().color(QPalette.ColorRole.ButtonText), QColor(TEXT_NORMAL))
        QTest.mousePress(cancel, Qt.MouseButton.LeftButton)
        self.assertEqual(cancel.grab().toImage().pixelColor(cancel.width() // 2, 0), QColor(highlight))
        self.assertEqual(cancel.palette().color(QPalette.ColorRole.ButtonText), QColor(TEXT_NORMAL))
        QTest.mouseRelease(cancel, Qt.MouseButton.LeftButton)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_reveal_hide_and_copy_use_actual_address_while_mask_never_stores_it(self) -> None:
        """The masked field contains only placeholders, but Copy targets the full selected account."""
        self.panel.set_address(self.alice)
        self.assertEqual(self.panel._address.text(), self.panel.ACCOUNT_MASK_TEXT)
        self.assertEqual(self.panel._address.echoMode(), QLineEdit.EchoMode.Password)
        self.assertEqual(self.panel._address.property('waiting'), 'false')
        self.assertNotIn(self.alice, self.panel._address.text())
        QTest.mouseClick(self.panel._copy_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.clipboard.text(), self.alice)
        self.assertFalse(self.panel._address_visible)
        QTest.mouseClick(self.panel._show_address_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.panel._address.text(), self.panel.ACCOUNT_MASK_TEXT)
        self.assertFalse(self.panel._address_visible)
        popover  = self._confirmation()
        accepted = QSignalSpy(popover.accepted)
        QTest.mouseClick(popover.show_button, Qt.MouseButton.LeftButton)
        self.assertEqual(accepted.count(), 1)
        self.assertFalse(self.panel._reveal_handle.is_open())
        self.assertEqual(self.panel._address.text(), self.alice)
        self.assertEqual(self.panel._address.echoMode(), QLineEdit.EchoMode.Normal)
        self.assertEqual(self.panel._show_address_button.text(), 'Hide')
        self.panel.set_address(self.alice)
        self.assertTrue(self.panel._address_visible)
        self.assertEqual(self.panel._address.text(), self.alice)
        QTest.mouseClick(self.panel._show_address_button, Qt.MouseButton.LeftButton)
        self.assertFalse(self.panel._reveal_handle.is_open())
        self.assertEqual(self.panel._address.text(), self.panel.ACCOUNT_MASK_TEXT)
        self.assertEqual(self.panel._show_address_button.text(), 'Show')
        QTest.mouseClick(self.panel._show_address_button, Qt.MouseButton.LeftButton)
        self.panel.hide_address()
        self.assertFalse(self.panel._address_visible)
        self.assertEqual(self.panel._address.text(), self.panel.ACCOUNT_MASK_TEXT)
        self.panel.hide_address()

    def test_cancel_close_and_second_show_click_leave_address_masked(self) -> None:
        """Dismiss the confirmation without disclosing the account through any close path."""
        self.panel.set_address(self.alice)
        for action in ('cancel', 'close', 'toggle'):
            with self.subTest(action=action):
                self.panel._show_address_button.click()
                popover  = self._confirmation()
                accepted = QSignalSpy(popover.accepted)
                finished = QSignalSpy(popover.finished)
                if action == 'cancel':
                    rejected = QSignalSpy(popover.rejected)
                    QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
                    self.assertEqual(rejected.count(), 1)
                elif action == 'close':
                    popover.close()
                else:
                    self.panel._show_address_button.click()
                self.assertEqual(accepted.count(), 0)
                self.assertEqual(finished.count(), 1)
                self.assertFalse(self.panel._reveal_handle.is_open())
                self.assertTrue(popover.isHidden())
                self.assertFalse(self.panel._address_visible)
                self.assertEqual(self.panel._address.text(), self.panel.ACCOUNT_MASK_TEXT)
                self.assertEqual(self.panel._show_address_button.text(), 'Show')

    def test_confirmation_arrow_tracks_show_button_when_panel_moves_and_resizes(self) -> None:
        """Keep the top-right arrow beneath Show using window coordinates."""
        self.panel.set_address(self.alice)
        self.panel._show_address_button.click()
        popover = self._confirmation()
        self.assertIs(popover.parentWidget(), self.owner)
        self.assertEqual(popover.ARROW_EDGE, 'top')
        for geometry in ((10, 10, 1080, 60), (40, 80, 1000, 60), (40, 80, 900, 60)):
            with self.subTest(geometry=geometry):
                self.panel.setGeometry(*geometry)
                self.app.processEvents()
                button = self.panel._show_address_button
                anchor = button.mapTo(self.owner, QPoint(button.width() // 2, button.height()))
                self.assertEqual(popover.x() + popover._arrow_tip_x, anchor.x())
                self.assertEqual(popover.y(), anchor.y() + 2)
                self.assertGreater(popover._arrow_tip_x, popover.width() // 2)
                self.assertTrue(self.owner.rect().contains(popover.geometry()))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_change_masks_previous_address_and_copy_targets_only_replacement(self) -> None:
        """Bob replacing a revealed Alice address must reset privacy state before any subsequent action."""
        self.panel.set_address(self.alice)
        self.panel._show_address_button.click()
        self._confirmation().show_button.click()
        self.assertTrue(self.panel._address_visible)
        self.panel.set_address(self.bob)
        self.assertFalse(self.panel._address_visible)
        self.assertNotIn(self.alice, self.panel._address.text())
        self.assertNotIn(self.bob, self.panel._address.text())
        self.panel._copy_button.click()
        self.assertEqual(self.clipboard.text(), self.bob)
        self.panel._show_address_button.click()
        self.assertEqual(self.panel._address.text(), self.panel.ACCOUNT_MASK_TEXT)
        self._confirmation().show_button.click()
        self.assertEqual(self.panel._address.text(), self.bob)
        self.panel.set_address('')
        self.assertFalse(self.panel._address_visible)
        self.assertEqual(self.panel._address.text(), 'Waiting for Onion Service')
        self.assertFalse(self.panel._copy_button.isEnabled())
        self.assertFalse(self.panel._show_address_button.isEnabled())

    def test_address_changes_and_panel_hiding_invalidate_pending_confirmation(self) -> None:
        """Prevent a dismissed confirmation from revealing a replacement account."""
        for action in ('replace', 'remove', 'hide_address', 'hide_panel'):
            with self.subTest(action=action):
                self.panel.show()
                self.panel.set_address(self.alice)
                self.panel._show_address_button.click()
                popover = self._confirmation()
                self.panel.set_address(self.alice)
                self.assertIs(self._confirmation(), popover)
                if action == 'replace':
                    self.panel.set_address(self.bob)
                elif action == 'remove':
                    self.panel.set_address('')
                elif action == 'hide_address':
                    self.panel.hide_address()
                else:
                    self.panel.hide()
                self.assertFalse(self.panel._reveal_handle.is_open())
                self.assertTrue(popover.isHidden())
                # A queued acceptance from the dismissed widget must have no effect.
                popover.accepted.emit()
                self.assertFalse(self.panel._address_visible)
                self.assertNotIn(self.alice, self.panel._address.text())
                self.assertNotIn(self.bob, self.panel._address.text())
