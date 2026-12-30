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

from typing import cast, ClassVar
from unittest.mock import Mock

from PySide6.QtCore import QCoreApplication, QEvent, QSignalBlocker, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QListWidgetItem, QPushButton

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.entities.group_id import GroupID
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover
from src.gui.transmitter.traffic_masking.traffic_masking_popovers import TrafficMaskingConfirmationPopover
from tests.factories import create_contact, nick_to_profile_pub_key


class TestTrafficMaskingMixin(unittest.TestCase):
    """Exercise real recipient selection and modeless confirmations up to the masking backend."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for anchored controls and queued layout passes."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create distinct contacts and a group with explicit backend masking state."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.group = GroupDisplay('Friends', GroupID(b'abcd').hr_value, (self.alice.address,), True, False)
        cast(dict[str, ContactDisplay], self.window.contacts_by_address).update(
            {self.alice.address: self.alice, self.bob.address: self.bob})
        cast(dict[str, GroupDisplay], self.window.groups_by_id)[self.group.group_id] = self.group
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Work')
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, load_message_log_automatically=False,
                                     message_text_contrast=50, auth_traffic_masking=False)
        self.backend.traffic_masking_target_uid = None
        self.backend.traffic_masking_target_name = ''
        self.backend.traffic_masking_allows_recipient.return_value = True
        self.backend.set_traffic_masking.side_effect = self.set_backend_masking
        self.backend.queue_traffic_masking_recipient.side_effect = self.bind_backend_masking
        self.window._backend = self.backend
        self.select(self.alice.address)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Release the confirmation while its owner and transcript still exist."""
        self.window.dismiss_traffic_masking_confirmation_popover()
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select(self, address: str, *, ready: bool = True) -> None:
        """Select a real account-bearing row without unrelated backend browsing commands."""
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.clear()
            row = QListWidgetItem('Same visible label')
            row.setData(Qt.ItemDataRole.UserRole, address)
            self.window.contacts_widget.addItem(row)
            self.window.contacts_widget.setCurrentItem(row)
        self.window.set_selected_recipient(address, ready=ready)
        self.window.update_conversation_state()

    def set_backend_masking(self, recipient: str, enabled: bool) -> None:
        """Publish backend state only after the captured request succeeds."""
        self.backend.settings.traffic_masking = enabled
        self.backend.traffic_masking_target_uid = recipient if enabled else None
        self.backend.traffic_masking_target_name = 'Backend Alice' if enabled else ''

    def bind_backend_masking(self, recipient: str, *, queue_receiver: bool) -> None:
        """Publish the backend lock before the GUI can report binding success."""
        self.assertTrue(queue_receiver)
        self.backend.traffic_masking_target_uid = recipient
        names = {self.alice.address: self.alice.nick, self.bob.address: self.bob.nick}
        self.backend.traffic_masking_target_name = names[recipient]

    def popover(self) -> TrafficMaskingConfirmationPopover:
        """Require the actual confirmation currently owned by the window."""
        popover = self.window._traffic_masking_popover.confirmation_popover
        self.assertIsNotNone(popover)
        return cast(TrafficMaskingConfirmationPopover, popover)

    def click(self, text: str) -> None:
        """Activate one native confirmation control by its displayed intent."""
        button = next(button for button in self.popover().findChildren(QPushButton) if button.text() == text)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_masking_indicator_follows_backend_target_and_clears_when_unassigned_or_disabled(self) -> None:
        """Mark the confirmed profile independently of its label or the active profile."""
        work     = nick_to_profile_pub_key('Work')
        personal = nick_to_profile_pub_key('Personal')

        self.window.profiles_widget.clear()
        for profile in (work, personal):
            item = QListWidgetItem('Same visible label')
            item.setData(Qt.ItemDataRole.UserRole, profile)
            self.window.profiles_widget.addItem(item)
        self.backend.onion_service.profiles.active_profile_pub_key = personal

        for enabled, target, expected in ((True, work, (True, False)),
                                          (True, personal, (False, True)),
                                          (True, None, (False, False)),
                                          (True, work, (True, False)),
                                          (False, work, (False, False))):
            with self.subTest(enabled=enabled, target=target):
                self.backend.settings.traffic_masking = enabled
                self.backend.traffic_masking_target_profile = target
                self.window.refresh_traffic_masking_indicators()
                for row, masked in enumerate(expected):
                    item = self.window.profiles_widget.item(row)
                    self.assertEqual(item.data(RecipientListDelegate.TRAFFIC_MASKING_ROLE), masked)
        self.backend.set_traffic_masking.assert_not_called()

    def test_target_name_uses_backend_then_recipient_snapshot_without_retargeting(self) -> None:
        """Resolve names in authority order independently of the browsed Bob row."""
        self.assertEqual(self.window.traffic_masking_target_name(), '')
        self.assertIn('the selected conversation', self.window.traffic_masking_block_message())
        self.select(self.bob.address)
        self.window._traffic_masking_recipient = self.alice.address
        self.assertEqual(self.window.traffic_masking_target_name(), 'Alice')
        self.window._traffic_masking_recipient = GroupID.from_string(self.group.group_id)
        self.assertEqual(self.window.traffic_masking_target_name(), 'Friends')
        missing_group_id = GroupID(b'GONE')
        self.window._traffic_masking_recipient = missing_group_id
        self.assertEqual(self.window.traffic_masking_target_name(), missing_group_id.hr_value)
        self.window._traffic_masking_recipient = 'not-yet-loaded'
        self.assertEqual(self.window.traffic_masking_target_name(), 'not-yet-loaded')
        self.window._traffic_masking_recipient_name = 'Retained name'
        self.assertEqual(self.window.traffic_masking_target_name(), 'Retained name')
        self.backend.traffic_masking_target_name = 'Authoritative name'
        self.assertEqual(self.window.traffic_masking_target_name(), 'Authoritative name')
        self.window._backend = None
        self.assertFalse(self.window.traffic_masking_enabled())
        self.assertEqual(self.window.traffic_masking_target_name(), 'Retained name')

    def test_button_state_and_hidden_anchor_dismiss_without_reporting_rejection(self) -> None:
        """Hide an anchored prompt silently and reflect the actual backend's enabled setting."""
        self.window.toggle_traffic_masking()
        self.assertTrue(self.popover().isVisible())
        self.assertGreaterEqual(self.popover().x(), 8)
        self.window.set_status('Keep status')
        self.window.set_traffic_masking_button_visible(False)
        self.assertIsNone(self.window._traffic_masking_popover.confirmation_popover)
        self.assertEqual(self.window.status_text, 'Keep status')
        button = self.window.conversation_pane.traffic_masking_button
        self.assertFalse(button.isEnabled())
        self.backend.settings.traffic_masking = True
        self.window.set_traffic_masking_button_visible(True)
        self.assertEqual(button.toolTip(), 'Disable Traffic Masking')
        self.assertEqual(button.property('trafficMaskingActive'), 'true')
        self.window.toggle_traffic_masking()
        button.hide()
        self.window.position_traffic_masking_confirmation_popover()
        self.assertIsNone(self.window._traffic_masking_popover.confirmation_popover)
        self.window.position_traffic_masking_confirmation_popover()

    def test_masking_toggle_is_disabled_outside_the_locked_conversation(self) -> None:
        """Allow toggling only in the locked conversation until masking is disabled."""
        button = self.window.conversation_pane.traffic_masking_button
        self.assertTrue(button.isEnabled())
        self.backend.traffic_masking_allows_recipient.side_effect = (
            lambda recipient: recipient == self.backend.traffic_masking_target_uid)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.click('Enable')

        for selector in (self.bob.address, self.window.group_selector(self.group.group_id)):
            with self.subTest(selector=selector):
                self.select(selector)
                self.assertTrue(button.isVisible())
                self.assertFalse(button.isEnabled())
                self.assertEqual(button.property('trafficMaskingActive'), 'false')
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.assertIsNone(self.window._traffic_masking_popover.confirmation_popover)

        self.select(self.alice.address)
        self.assertTrue(button.isEnabled())
        self.assertEqual(button.property('trafficMaskingActive'), 'true')
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.click('Disable')

        self.select(self.bob.address)
        self.assertTrue(button.isEnabled())
        self.assertEqual(button.toolTip(), 'Enable Traffic Masking')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_enable_confirmation_keeps_alice_after_browsing_bob_and_connects_once(self) -> None:
        """Repeated opening must preserve one captured request and one backend commitment."""
        self.window.toggle_traffic_masking()
        first = self.popover()
        body = first.findChild(QLabel, 'mutedLabel')
        self.assertIsNotNone(body)
        self.assertIn('Alice', cast(QLabel, body).text())
        self.backend.set_traffic_masking.assert_not_called()
        self.select(self.bob.address)
        self.window.toggle_traffic_masking()
        self.assertIs(self.popover(), first)
        self.click('Enable')
        self.backend.set_traffic_masking.assert_called_once_with(self.alice.address, True)
        self.assertEqual(self.window.traffic_masking_recipient, self.alice.address)
        self.assertEqual(self.window.status_text, 'Traffic masking enabled for Backend Alice')
        self.assertIsNone(self.window._traffic_masking_popover.confirmation_popover)
        self.window.toggle_traffic_masking()
        self.click('Cancel')
        self.assertEqual(self.window.status_text, 'Traffic masking remains enabled.')
        self.assertEqual(self.backend.set_traffic_masking.call_count, 1)

    def test_cancel_enable_and_recheck_backend_before_acceptance(self) -> None:
        """Cancellation, backend loss and an already enabled session never queue another enable."""
        self.window.toggle_traffic_masking()
        self.click('Cancel')
        self.assertEqual(self.window.status_text, 'Traffic masking not enabled.')
        self.window.toggle_traffic_masking()
        self.backend.settings.traffic_masking = True
        self.backend.traffic_masking_target_name = 'Backend Bob'
        self.backend.traffic_masking_target_uid = self.bob.address
        self.click('Enable')
        self.assertEqual(self.window.status_text, 'Traffic masking already enabled for Backend Bob')
        self.backend.settings.traffic_masking = False
        self.window.toggle_traffic_masking()
        self.window._backend = None
        self.click('Enable')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window.toggle_traffic_masking()
        self.window._disable_traffic_masking()
        self.backend.set_traffic_masking.assert_not_called()

    def test_eligibility_excludes_unready_empty_and_embedded_workflows(self) -> None:
        """Block enable until a stable backend recipient is ready outside embedded forms."""
        self.select(self.alice.address, ready=False)
        self.assertFalse(self.window.current_selection_allows_traffic_masking())
        self.window.toggle_traffic_masking()
        self.assertIn('Select a contact or group', self.window.status_text)
        self.window.set_selected_contact_ready(True)
        self.window._add_contact_dialog = AddContactDialog(self.window)
        self.assertFalse(self.window.current_selection_allows_traffic_masking())
        self.window._add_contact_dialog = None
        self.window._key_exchange_dialog = PSKDisclaimerDialog(self.window)
        self.assertFalse(self.window.current_selection_allows_traffic_masking())
        self.window._key_exchange_dialog = None
        empty = GroupDisplay('Empty', GroupID(b'efgh').hr_value, (), True, False)
        cast(dict[str, GroupDisplay], self.window.groups_by_id)[empty.group_id] = empty
        self.select(self.window.group_selector(empty.group_id))
        self.assertFalse(self.window.current_selection_allows_traffic_masking())
        self.window.set_selected_recipient(None)
        self.assertFalse(self.window.current_selection_allows_traffic_masking())
        self.backend.queue_traffic_masking_recipient.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_write_gate_binds_once_and_backend_verdict_blocks_other_recipient(self) -> None:
        """Queue an unassigned lock before publishing it and defer write permission to backend policy."""
        self.assertTrue(self.window.traffic_masking_allows_write_to_recipient(self.bob.address))
        self.assertFalse(self.window.traffic_masking_blocks_recipient(None))
        self.assertIsNone(self.window.queue_receiver_selection_for_recipient(self.bob.address))
        self.assertFalse(self.window._bind_traffic_masking_to_current_selection())
        self.backend.settings.traffic_masking = True
        self.assertTrue(self.window.traffic_masking_blocks_recipient(None))
        self.assertTrue(self.window.traffic_masking_allows_write_to_recipient(self.alice.address))
        self.backend.queue_traffic_masking_recipient.assert_called_once_with(self.alice.address, queue_receiver=True)
        self.assertEqual(self.window.traffic_masking_recipient, self.alice.address)
        self.backend.traffic_masking_allows_recipient.return_value = False
        self.assertFalse(self.window.traffic_masking_allows_write_to_recipient(self.bob.address))
        self.backend.traffic_masking_allows_recipient.assert_any_call(self.bob.address)
        self.assertIn('Alice', self.window.status_text)
        self.assertEqual(self.backend.queue_traffic_masking_recipient.call_count, 1)
        self.backend.traffic_masking_target_uid = self.alice.address
        self.backend.traffic_masking_target_name = 'Confirmed Alice'
        self.backend.traffic_masking_allows_recipient.return_value = True
        self.assertTrue(self.window.traffic_masking_allows_write_to_recipient(self.alice.address))
        self.assertEqual(self.window._traffic_masking_recipient_name, 'Confirmed Alice')

    def test_unassigned_masking_rejects_missing_selection_and_failed_binding(self) -> None:
        """A failed backend lock leaves no local success state and exposes the failure."""
        self.backend.settings.traffic_masking = True
        self.window.set_selected_contact_ready(False)
        self.assertFalse(self.window._bind_traffic_masking_to_current_selection())
        self.assertFalse(self.window.traffic_masking_allows_write_to_recipient(self.alice.address))
        self.assertIn('select a contact or group', self.window.status_text)
        self.window.set_selected_contact_ready(True)
        self.backend.queue_traffic_masking_recipient.side_effect = RuntimeError('Binding rejected')
        self.assertFalse(self.window.traffic_masking_allows_write_to_recipient(self.alice.address))
        self.assertEqual(self.window.status_text, 'Binding rejected')
        self.assertIsNone(self.window.traffic_masking_recipient)
        self.window.ensure_traffic_masking_lock()
        self.assertEqual(self.window.status_text, 'Binding rejected')
        self.assertIsNone(self.window.traffic_masking_recipient)

    def test_refresh_retains_authoritative_lock_and_binds_only_without_one(self) -> None:
        """Respect a backend lock before contacts load and clear it only when masking is disabled."""
        self.window.ensure_traffic_masking_lock()
        self.backend.settings.traffic_masking = True
        self.backend.traffic_masking_target_uid = self.bob.address
        self.backend.traffic_masking_target_name = 'Backend Bob'
        self.window.ensure_traffic_masking_lock()
        self.assertEqual(self.window.traffic_masking_recipient, '')
        self.window.ensure_traffic_masking_lock()
        self.backend.queue_traffic_masking_recipient.assert_not_called()
        self.backend.settings.traffic_masking = False
        self.window.ensure_traffic_masking_lock()
        self.assertIsNone(self.window.traffic_masking_recipient)
        self.backend.settings.traffic_masking = True
        self.backend.traffic_masking_target_uid = None
        self.backend.traffic_masking_target_name = ''
        self.window.set_selected_contact_ready(False)
        self.window.ensure_traffic_masking_lock()
        self.assertIsNone(self.window.traffic_masking_recipient)
        self.window.set_selected_contact_ready(True)
        self.window.ensure_traffic_masking_lock()
        self.backend.queue_traffic_masking_recipient.assert_called_once_with(self.alice.address, queue_receiver=True)
        self.assertEqual(self.window.status_text, 'Traffic masking enabled for Alice')

    def test_enable_and_disable_failures_preserve_lock_until_backend_success(self) -> None:
        """Rejected commitments keep state intact and never publish success."""
        self.backend.set_traffic_masking.side_effect = OSError('Enable rejected')
        self.window.toggle_traffic_masking()
        self.click('Enable')
        self.assertEqual(self.window.status_text, 'Enable rejected')
        self.assertIsNone(self.window.traffic_masking_recipient)
        self.backend.settings.traffic_masking = True
        self.window._traffic_masking_recipient = self.alice.address
        self.window._traffic_masking_recipient_name = 'Alice'
        self.backend.set_traffic_masking.side_effect = RuntimeError('Disable rejected')
        self.window.toggle_traffic_masking()
        self.click('Disable')
        self.assertEqual(self.window.status_text, 'Disable rejected')
        self.assertEqual(self.window.traffic_masking_recipient, self.alice.address)
        self.backend.set_traffic_masking.side_effect = self.set_backend_masking
        self.select(self.bob.address)
        self.window.toggle_traffic_masking()
        self.click('Disable')
        self.backend.set_traffic_masking.assert_called_with(self.alice.address, False)
        self.backend.select_contact.assert_called_once_with(self.bob.address)
        self.assertEqual(self.window.status_text, 'Traffic masking disabled')
        self.assertIsNone(self.window.traffic_masking_recipient)

    def test_disable_reselects_visible_group_and_preserves_reselection_failure(self) -> None:
        """Report Receiver selection failure even when disabling masking itself succeeded."""
        self.backend.settings.traffic_masking = True
        self.window._traffic_masking_recipient = self.alice.address
        self.select(self.window.group_selector(self.group.group_id))
        self.window._disable_traffic_masking()
        self.backend.select_group.assert_called_once_with(GroupID.from_string(self.group.group_id))
        self.backend.settings.traffic_masking = True
        self.backend.select_group.side_effect = RuntimeError('Receiver selection failed')
        self.window._disable_traffic_masking()
        self.assertEqual(self.window.status_text, 'Receiver selection failed')
        self.assertFalse(self.backend.settings.traffic_masking)
        self.window.set_selected_recipient(None)
        self.assertTrue(self.window._sync_current_selection_after_traffic_masking_disabled())
        self.window._backend = None
        self.assertTrue(self.window._sync_current_selection_after_traffic_masking_disabled())

    def test_authentication_keeps_the_captured_recipient_and_reports_cancellation(self) -> None:
        """Apply the authenticated choice to Alice even after browsing Bob."""
        self.backend.settings.auth_traffic_masking = True
        self.window.toggle_traffic_masking()
        authentication = self.window._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        self.backend.set_traffic_masking.assert_not_called()
        self.select(self.bob.address)
        self.backend.authenticate_master_password.return_value = True
        authentication.authenticate_button.click()
        self.backend.set_traffic_masking.assert_called_once_with(self.alice.address, True)
        self.assertEqual(self.window.traffic_masking_recipient, self.alice.address)
        self.window.toggle_traffic_masking()
        authentication = self.window._action_authentication_popover
        assert isinstance(authentication, ActionAuthenticationPopover)
        authentication.reject()
        self.assertEqual(self.window.status_text, 'Traffic masking remains enabled.')

    def test_pending_change_is_canceled_when_backend_or_profile_changes(self) -> None:
        """Never apply a captured masking choice to a replacement session or profile."""
        for change in ('backend', 'profile'):
            with self.subTest(change=change):
                self.window._backend = self.backend
                self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Work')
                self.window.toggle_traffic_masking()
                if change == 'backend':
                    self.window._backend = Mock(spec=TransmitterBackend)
                else:
                    self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Personal')
                self.click('Enable')
                self.assertEqual(self.window.status_text,
                                 'Traffic masking change canceled: the active profile changed.')
                self.backend.set_traffic_masking.assert_not_called()
        self.window._backend = self.backend

    def test_opening_or_enabling_without_backend_reports_unavailable(self) -> None:
        """Reject missing backend state at each masking action boundary."""
        self.window._backend = None
        self.window._open_traffic_masking_enable_popover(self.alice.address, 'Alice')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._enable_traffic_masking(self.alice.address, 'Alice')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.backend.set_traffic_masking.assert_not_called()


if __name__ == '__main__':
    unittest.main()
