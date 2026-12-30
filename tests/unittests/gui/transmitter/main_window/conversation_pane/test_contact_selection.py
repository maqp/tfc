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

from dataclasses import replace
from typing import cast, ClassVar, Optional as O
from unittest.mock import Mock, patch, PropertyMock

from PySide6.QtCore import QCoreApplication, QEvent, QSignalBlocker, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialog, QListWidgetItem

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.common.entities.group_id import GroupID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import KexStatus, KexMethod
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_details.contact_details_mixin import ContactDetailsMixin
from src.gui.transmitter.contact_management.contact_sharing.contact_sharing_mixin import ContactSharingMixin
from src.gui.transmitter.main_window.conversation_pane.conversation_header import ConversationHeaderMixin
from src.gui.transmitter.main_window.conversation_pane.conversation_state import ConversationStateMixin
from src.gui.transmitter.main_window.conversation_pane.embedded_workflow_host import ContactCreationMixin
from src.gui.transmitter.main_window.conversation_pane.message_composer_actions import ComposerActionsMixin
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import ContactListMixin
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_ACCOUNT, SYSTEM_LOG_ACCOUNT, SYSTEM_LOG_TITLE
from src.gui.transmitter.traffic_masking.traffic_masking_mixin import TrafficMaskingMixin
from tests.factories import create_contact, nick_to_profile_pub_key


class TestContactSelection(unittest.TestCase):
    """Route real list selections through the composed window to isolated backend requests."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for list signals and owned feedback timers."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create two distinct contacts and a group on a real Transmitter window."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.group = GroupDisplay('Friends', GroupID(b'abcd').hr_value,
                                  (self.alice.address, self.bob.address), True, False)
        self.contacts = cast(dict[str, ContactDisplay], self.window.contacts_by_address)
        self.groups = cast(dict[str, GroupDisplay], self.window.groups_by_id)
        self.contacts.update({self.alice.address: self.alice, self.bob.address: self.bob})
        self.groups.update({self.group.group_id: self.group})
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, load_message_log_automatically=False,
                                     message_text_contrast=50, notify_duration=1)
        self.backend.select_contact.side_effect = self.confirm_contact
        self.backend.select_group.return_value = self.group
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
        self.window._backend = self.backend
        self.app.processEvents()

    def tearDown(self) -> None:
        """Drain transcript events while controls exist before deleting the window."""
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def add_row(self, address: str) -> QListWidgetItem:
        """Install an unselected row carrying the full backend selector."""
        row = QListWidgetItem('Identical display label')
        row.setData(Qt.ItemDataRole.UserRole, address)
        self.window.contacts_widget.addItem(row)
        return row

    def confirm_contact(self, address: str, *, queue_receiver: O[bool]) -> object:
        """Return the backend-confirmed snapshot for the requested identity."""
        self.assertIsNone(queue_receiver)
        return self.window.contact_for_address(address)

    def select_row(self, row: O[QListWidgetItem], previous: O[QListWidgetItem]) -> None:
        """Install the native current row before delivering its selection slot once."""
        with QSignalBlocker(self.window.contacts_widget):
            if row is None:
                self.window.contacts_widget.setCurrentRow(-1)
            else:
                self.window.contacts_widget.setCurrentItem(row)
        self.window.select_contact(row, previous)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Selection state and presentation                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_selection_uses_full_identity_and_confirmed_contact_snapshot(self) -> None:
        """Equal row text cannot cross-wire Alice and Bob or imply backend readiness."""
        self.add_row(self.alice.address)
        self.add_row(self.bob.address)
        confirmed_bob = replace(self.bob, nick='Confirmed Bob')
        self.backend.select_contact.side_effect = None
        self.backend.select_contact.return_value = confirmed_bob
        self.window.contacts_widget.setCurrentRow(1)
        self.backend.select_contact.assert_called_once_with(self.bob.address, queue_receiver=None)
        self.assertEqual(self.window.selected_address, self.bob.address)
        self.assertEqual(self.window.conversation_title.text(), confirmed_bob.nick)
        self.assertIs(self.contacts[self.bob.address], confirmed_bob)
        self.assertNotEqual(self.window.conversation_title.text(), self.alice.nick)
        self.assertTrue(self.window._conversation_state.selected_contact_ready)
        self.assertEqual(self.window.status_text, 'Selected Confirmed Bob')
        self.backend.select_contact.return_value = self.alice
        self.window.contacts_widget.setCurrentRow(0)
        self.assertEqual(self.backend.select_contact.call_args.args, (self.alice.address,))
        self.assertEqual(self.window.conversation_title.text(), self.alice.nick)
        self.assertEqual(self.backend.select_contact.call_count, 2)
        self.backend.select_group.assert_not_called()

    def test_same_recipient_preserves_surfaces_but_changed_or_empty_selection_closes_them(self) -> None:
        """Dismiss stale identity-bound surfaces when the recipient changes or disappears."""
        row = self.add_row(self.alice.address)
        self.window.set_selected_recipient(self.alice.address)
        with patch.object(ContactDetailsMixin, 'close_contact_settings_card') as settings, \
                patch.object(ContactSharingMixin, 'close_share_contact_popover') as sharing, \
                patch.object(TrafficMaskingMixin, 'dismiss_traffic_masking_confirmation_popover') as masking, \
                patch.object(ComposerActionsMixin, 'dismiss_traffic_masked_file_confirmation_popover') as files:
            self.select_row(row, None)
            settings.assert_not_called()
            sharing.assert_not_called()
            masking.assert_not_called()
            files.assert_not_called()
            self.select_row(self.add_row(self.bob.address), row)
            settings.assert_called_once_with()
            sharing.assert_called_once_with()
            masking.assert_called_once_with()
            files.assert_called_once_with()
            self.select_row(None, row)
            self.assertIsNone(self.window.selected_address)
            self.assertFalse(self.window._conversation_state.selected_contact_ready)
            self.assertEqual(settings.call_count, 2)
            self.assertEqual(sharing.call_count, 2)
            self.assertEqual(files.call_count, 2)

    def test_changed_recipient_retires_active_key_exchange_before_selection(self) -> None:
        """Close the previous exchange even when selecting the next recipient fails."""
        self.window.set_selected_recipient(self.alice.address)
        workflow = QDialog(self.window)
        self.backend.select_contact.side_effect = OSError('Selection unavailable')
        with patch.object(TransmitterMainWindow, 'active_key_exchange_dialog',
                          new_callable=PropertyMock, return_value=workflow), \
                patch.object(ContactCreationMixin, 'clear_embedded_key_exchange') as clear:
            self.select_row(self.add_row(self.bob.address), None)
            self.assertEqual(clear.call_count, 2)
            clear.assert_called_with()
        self.assertEqual(self.window.status_text, 'Selection unavailable')
        self.assertFalse(self.window._conversation_state.selected_contact_ready)

    def test_click_feedback_restarts_one_owned_timer(self) -> None:
        """Only the latest click controls when contact feedback disappears."""
        row = self.add_row(self.alice.address)
        self.window.flash_contact_selection(row)
        self.window.flash_contact_selection(row)
        self.assertEqual(self.window.contacts_widget.property('contactFlash'), 'true')
        timeout = QSignalSpy(self.window._contact_flash_timer.timeout)
        self.assertTrue(timeout.wait(1000))
        self.assertEqual(timeout.count(), 1)
        self.assertEqual(self.window.contacts_widget.property('contactFlash'), 'false')

    def test_draft_headers_and_foreign_workflow_retirement(self) -> None:
        """Keep an account draft but retire group/profile/key workflows incompatible with the selected recipient."""
        draft_address = ADD_CONTACT_PLACEHOLDER_ACCOUNT
        draft_row = self.add_row(draft_address)
        workflow = QDialog(self.window)
        with patch.object(TransmitterMainWindow, 'active_group_dialog', new_callable=PropertyMock, return_value=workflow), \
                patch.object(ConversationHeaderMixin, 'render_group_form_header') as group_header, \
                patch.object(ConversationStateMixin, 'update_conversation_state'), \
                patch.object(ContactCreationMixin, 'clear_embedded_group_form') as clear_group:
            self.select_row(draft_row, None)
            group_header.assert_called_once_with()
            self.select_row(self.add_row(self.alice.address), draft_row)
            clear_group.assert_called_once_with(remove_placeholder=True)
        with patch.object(ConversationHeaderMixin, 'render_add_contact_header') as contact_header, \
                patch.object(ConversationStateMixin, 'update_conversation_state'):
            self.select_row(draft_row, None)
            contact_header.assert_called_once_with()
        row = self.add_row(self.alice.address)
        with patch.object(TransmitterMainWindow, 'active_add_contact_dialog', new_callable=PropertyMock, return_value=workflow), \
                patch.object(ContactCreationMixin, 'clear_profile_selection') as clear_profile:
            self.select_row(row, None)
            clear_profile.assert_not_called()
        with patch.object(TransmitterMainWindow, 'active_profile_selection_dialog', new_callable=PropertyMock, return_value=workflow), \
                patch.object(ContactCreationMixin, 'clear_profile_selection') as clear_profile, \
                patch.object(ContactListMixin, 'remove_add_contact_placeholder') as remove:
            self.select_row(row, None)
            clear_profile.assert_called_once_with()
            remove.assert_called_once_with()
        with patch.object(ContactListMixin, 'add_contact_placeholder_visible', new_callable=PropertyMock, return_value=True), \
                patch.object(TransmitterMainWindow, 'active_key_exchange_dialog', new_callable=PropertyMock, return_value=workflow), \
                patch.object(ContactCreationMixin, 'clear_embedded_key_exchange') as clear_exchange, \
                patch.object(ConversationStateMixin, 'update_conversation_state'):
            self.select_row(row, None)
            self.assertEqual(clear_exchange.call_args_list[0].kwargs, {'remove_add_placeholder': True})

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Backend recipient activation                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_group_selection_uses_id_and_applies_only_confirmed_snapshot(self) -> None:
        """Bind the group ID rather than its row label or a contact's account."""
        selector = self.window.group_selector(self.group.group_id)
        confirmed_group = replace(self.group, name='Confirmed Friends')
        self.backend.select_group.return_value = confirmed_group
        self.select_row(self.add_row(selector), None)
        self.backend.select_group.assert_called_once_with(self.group.group_id, queue_receiver=None)
        self.backend.select_contact.assert_not_called()
        self.assertEqual(self.window.conversation_title.text(), confirmed_group.name)
        self.assertIs(self.groups[self.group.group_id], confirmed_group)
        self.assertTrue(self.window._conversation_state.selected_contact_ready)
        self.assertEqual(self.window.status_text, "Selected group 'Confirmed Friends'")

    def test_missing_or_unready_recipients_never_report_success(self) -> None:
        """Treat disappeared snapshots and startup without a backend as unavailable selections."""
        for address, expected in ((self.bob.address, f"Contact '{self.bob.address}' is no longer available"),
                                  (self.window.group_selector(self.group.group_id),
                                   f"Group '{self.group.group_id}' is no longer available")):
            with self.subTest(address=address):
                self.contacts.clear()
                self.groups.clear()
                row = self.add_row(address)
                with QSignalBlocker(self.window.contacts_widget):
                    self.window.contacts_widget.takeItem(self.window.contacts_widget.row(row))
                    self.window.contacts_widget.setCurrentRow(-1)
                self.window.select_contact(row, None)
                self.assertEqual(self.window.status_text, expected)
                self.assertFalse(self.window._conversation_state.selected_contact_ready)
        self.contacts.update({self.alice.address: self.alice})
        self.groups.update({self.group.group_id: self.group})
        self.window._backend = None
        for address in (self.alice.address, self.window.group_selector(self.group.group_id)):
            with self.subTest(address=address):
                self.select_row(self.add_row(address), None)
                self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
                self.assertFalse(self.window._conversation_state.selected_contact_ready)
        self.backend.select_contact.assert_not_called()
        self.backend.select_group.assert_not_called()

    def test_failed_contact_or_group_activation_stays_unready(self) -> None:
        """Consume recoverable backend failures at the selection slot without claiming successful binding."""
        self.backend.select_contact.side_effect = OSError('Contact queue unavailable')
        self.backend.select_group.side_effect = SoftError('Group queue busy')
        for address, expected in ((self.alice.address, 'Contact queue unavailable'),
                                  (self.window.group_selector(self.group.group_id), 'Group queue busy')):
            with self.subTest(address=address):
                self.select_row(self.add_row(address), None)
                self.assertEqual(self.window.status_text, expected)
                self.assertFalse(self.window._conversation_state.selected_contact_ready)

    def test_pending_public_key_exchange_resumes_exact_contact_without_receiver_reselection(self) -> None:
        """Resume Bob's pending setup, with backend failure and absent-backend states kept retryable."""
        pending = replace(self.bob, kex_status=KexStatus.PUB_KEY_PENDING)
        self.contacts.update({pending.address: pending})
        row = self.add_row(pending.address)
        public_key = Mock(spec=MLKEM1024X448PublicKeyDisplay)
        self.backend.begin_mlkem1024x448_contact_add.return_value = public_key
        with patch.object(ContactCreationMixin, 'show_mlkem1024x448_key_exchange') as show:
            self.select_row(row, None)
            self.backend.begin_mlkem1024x448_contact_add.assert_called_once_with(
                pending.address, pending.nick, KexMethod.MLKEM1024_X448, queue_receiver_pending=False)
            show.assert_called_once_with(public_key, select_address=pending.address)
        self.backend.begin_mlkem1024x448_contact_add.side_effect = OSError('Exchange unavailable')
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh:
            self.select_row(row, None)
            refresh.assert_called_once_with(select_address='')
        self.assertEqual(self.window.status_text, 'Exchange unavailable')
        self.window._backend = None
        self.select_row(row, None)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.backend.select_contact.assert_not_called()

    def test_pending_contact_receiver_selection_failures_stop_key_exchange_and_report_status(self) -> None:
        """Keep a failed Receiver-window selection from resuming the contact's exchange workflow."""
        pending = replace(self.bob, kex_status=KexStatus.PUB_KEY_PENDING)
        self.contacts[pending.address] = pending
        errors = [KeyError('missing'), OSError('queue unavailable'), RuntimeError('not ready'),
                  SoftError('selection rejected', output=False), ValidationError('invalid recipient'),
                  ValueError('invalid window')]
        for error in errors:
            with self.subTest(error=type(error).__name__), \
                    patch.object(ConversationStateMixin, 'update_conversation_state') as update:
                self.backend.select_receiver_contact_window.side_effect = error
                self.window._select_contact_recipient(self.window, pending.address)
                self.backend.select_receiver_contact_window.assert_called_with(pending.address, queue_receiver=None)
                self.assertEqual(self.window.status_text, str(error))
                update.assert_called_once_with()
                self.backend.begin_mlkem1024x448_contact_add.assert_not_called()
                self.backend.select_contact.assert_not_called()

    def test_traffic_masking_displays_pending_contact_without_starting_exchange(self) -> None:
        """Show Bob's identity while masking prohibits resuming public-key setup."""
        pending = replace(self.bob, kex_status=KexStatus.PUB_KEY_PENDING)
        self.contacts.update({pending.address: pending})
        self.backend.settings.traffic_masking = True
        self.select_row(self.add_row(pending.address), None)
        self.assertEqual(self.window.conversation_title.text(), pending.nick)
        self.assertEqual(self.window.status_text, 'Pending key exchange is disabled during Traffic Masking.')
        self.backend.begin_mlkem1024x448_contact_add.assert_not_called()
        self.backend.select_contact.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        System window navigation                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_system_log_button_preserves_return_target_and_selects_backend_once(self) -> None:
        """Open the log independently of the physical recipient row and preserve the previous conversation."""
        self.add_row(self.alice.address)
        self.window.contacts_widget.setCurrentRow(0)
        QTest.mouseClick(self.window.system_log_button, Qt.MouseButton.LeftButton)
        self.backend.select_system_log.assert_called_once_with(queue_receiver=True)
        self.assertEqual(self.window.selected_address, SYSTEM_LOG_ACCOUNT)
        self.assertEqual(self.window.special_window_return_address, self.alice.address)
        self.assertEqual(self.window.contacts_widget.currentRow(), -1)
        self.assertEqual(self.window.conversation_title.text(), SYSTEM_LOG_TITLE)
        self.assertEqual(self.window.conversation_title.toolTip(), '')
        self.window.select_system_log()
        self.assertEqual(self.backend.select_system_log.call_count, 1)
        self.assertTrue(self.window.system_log_button.isChecked())
        self.window.click_return_button()
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.assertEqual(self.backend.select_contact.call_count, 2)
        self.window.return_from_special_window()
        self.window.click_return_button()
        self.assertEqual(self.backend.select_contact.call_count, 2)

    def test_system_log_from_draft_without_backend_and_with_backend_failure(self) -> None:
        """Retire draft-owned screens and report backend failures instead of successful navigation."""
        self.window.set_selected_recipient(ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.window._backend = None
        self.window.select_system_log()
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.assertIsNone(self.window.special_window_return_address)
        self.window.set_selected_recipient(self.alice.address)
        self.window._backend = self.backend
        self.backend.select_system_log.side_effect = OSError('Log queue unavailable')
        self.window.select_system_log()
        self.assertEqual(self.window.status_text, 'Log queue unavailable')
        self.select_row(self.add_row(SYSTEM_LOG_ACCOUNT), None)
        self.assertEqual(self.backend.select_system_log.call_count, 1)

    def test_return_without_target_or_after_recipient_removal_is_safe(self) -> None:
        """Keep the log open when there is no surviving conversation to return to."""
        self.window.select_system_log()
        self.window.return_from_special_window()
        self.assertEqual(self.window.status_text, 'No previous conversation to return to')
        self.window.set_selected_recipient(self.bob.address)
        self.window.remember_special_window_return_target()
        self.window.select_system_log()
        self.contacts.pop(self.bob.address)
        self.window.return_from_special_window()
        self.assertIsNone(self.window.special_window_return_address)
        self.assertEqual(self.window.selected_address, SYSTEM_LOG_ACCOUNT)
        self.window.conversation_pane.return_button.setEnabled(False)
        self.window.click_return_button()
        self.assertEqual(self.window.selected_address, SYSTEM_LOG_ACCOUNT)


if __name__ == '__main__':
    unittest.main()
