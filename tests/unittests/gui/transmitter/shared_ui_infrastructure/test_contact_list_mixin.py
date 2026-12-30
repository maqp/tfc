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
from typing import cast, ClassVar
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QListWidgetItem

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.group_id import GroupID
from src.common.statics import FieldLength
from src.database.db_settings import Settings
from src.gui.common.settings.secondary_identifier_visibility import SecondaryIdentifierVisibility
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import ContactProfileChoice
from src.gui.transmitter.main_window.conversation_pane.contact_selection import ContactSelectionMixin
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import DraftRecipientPlaceholder
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_ACCOUNT, SYSTEM_LOG_ACCOUNT
from tests.factories import create_contact, nick_to_profile_pub_key


class TestContactListMixin(unittest.TestCase):
    """Verify real account-bearing rows, authoritative snapshots and profile-bound draft restoration."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for native selection signals and deferred transcript layout."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create contacts and groups whose display names cannot stand in for their distinct identities."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.group = GroupDisplay('Alice', GroupID(b'abcd').hr_value, (self.bob.address,), True, False)
        self.empty = GroupDisplay('Empty', GroupID(b'efgh').hr_value, (), True, False)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Work')
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, load_message_log_automatically=False,
                                     message_text_contrast=50)
        self.backend.list_profiles.return_value = []
        self.backend.list_contacts.return_value = [self.alice, self.bob]
        self.backend.list_groups.return_value = [self.group, self.empty]
        self.backend.select_contact.side_effect = lambda address, **_kwargs: self.window.contacts_by_address[address]
        self.backend.select_group.side_effect = lambda group_id, **_kwargs: self.window.groups_by_id[group_id]
        self.window._backend = self.backend
        self.window.refresh_contacts(emit_selection=False)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Drain live transcript events before deleting the actual list owner."""
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def row(self, address: str) -> QListWidgetItem:
        """Find a row using its account data independently of labels and position."""
        return next(self.window.contacts_widget.item(index) for index in range(self.window.contacts_widget.count())
                    if self.window.contacts_widget.item(index).data(Qt.ItemDataRole.UserRole) == address)

    def select(self, address: str) -> None:
        """Choose the actual account-bearing row through the normal Qt selection signal."""
        self.window.contacts_widget.setCurrentItem(self.row(address))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rows_keep_full_address_and_group_selector_with_configurable_metadata(self) -> None:
        """Identity stays in UserRole even when names collide or optional identifiers are hidden."""
        self.assertEqual(self.window.contacts_widget.count(), 4)
        for scope in (SecondaryIdentifierVisibility.BOTH_VIEWS, SecondaryIdentifierVisibility.HIDDEN):
            with self.subTest(scope=scope):
                self.window.display_settings.show_truncated_address_in = scope
                self.window.display_settings.show_group_id_in = scope
                alice_row = self.row(self.alice.address)
                group_row = self.row(self.window.group_selector(self.group.group_id))
                self.window.set_contact_item_display(alice_row, self.alice)
                self.window.set_group_item_display(group_row, self.group)
                self.assertEqual(alice_row.data(RecipientListDelegate.TITLE_ROLE), 'Alice')
                self.assertEqual(group_row.data(RecipientListDelegate.TITLE_ROLE), 'Alice')
                self.assertEqual(alice_row.data(Qt.ItemDataRole.UserRole), self.alice.address)
                self.assertEqual(group_row.data(Qt.ItemDataRole.UserRole), self.window.group_selector(self.group.group_id))
                self.assertEqual(alice_row.data(RecipientListDelegate.META_ROLE),
                                 self.alice.address[:FieldLength.ONION_ADDRESS_TRUNC] if scope.shows_contact_list() else '')
                self.assertEqual(group_row.data(RecipientListDelegate.META_ROLE), self.group.group_id if scope.shows_contact_list() else '')
        self.assertEqual(self.window.truncated_address(self.bob), self.bob.address[:FieldLength.ONION_ADDRESS_TRUNC])

    def test_draft_input_is_trimmed_and_displays_address_or_supplied_metadata(self) -> None:
        """Keep the draft data while identifier settings change how it is displayed."""
        placeholder = DraftRecipientPlaceholder.from_input('  <Bob>  ', ' AB C\nDE ', 'Pending group')
        self.assertEqual((placeholder.title, placeholder.address, placeholder.meta), ('<Bob>', 'abcde', 'Pending group'))
        self.window.show_add_contact_placeholder('  <Bob>  ', ' AB C\nDE ', 'Pending group')
        item = self.row(ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.assertEqual(item.data(RecipientListDelegate.TITLE_ROLE), '<Bob>')
        self.assertEqual(item.data(RecipientListDelegate.META_ROLE), 'abcde')
        self.window.display_settings.show_truncated_address_in = SecondaryIdentifierVisibility.HIDDEN
        self.window.set_add_contact_placeholder_item_display(item)
        self.assertEqual(item.data(RecipientListDelegate.META_ROLE), 'Pending group')
        self.assertEqual(self.window.add_contact_placeholder, placeholder)
        self.window.show_add_contact_placeholder('', '')
        self.assertEqual(item.data(RecipientListDelegate.TITLE_ROLE), '')
        self.assertEqual(item.data(RecipientListDelegate.META_ROLE), 'Draft address')
        self.assertEqual(self.window.contacts_widget.count(), 5)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_draft_creation_selection_reselection_and_edit_keep_one_pseudo_row(self) -> None:
        """Reopening the draft uses the same row and never routes it to a contact backend operation."""
        self.window.update_add_contact_placeholder('Ignored', self.bob.address)
        self.assertFalse(self.window.add_contact_placeholder_visible)
        self.window.select_add_contact_placeholder()
        item = self.row(ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.assertTrue(self.window.add_contact_placeholder_visible)
        self.assertIs(self.window.contacts_widget.currentItem(), item)
        self.window.select_add_contact_placeholder()
        self.assertIs(self.window.contacts_widget.currentItem(), item)
        self.window.update_add_contact_placeholder('  Bob draft ', self.bob.address.upper())
        self.assertEqual(self.window.add_contact_placeholder.title, 'Bob draft')
        self.assertEqual(self.window.add_contact_placeholder.address, self.bob.address)
        self.assertEqual(item.data(RecipientListDelegate.TITLE_ROLE), 'Bob draft')
        self.assertEqual(self.window.conversation_title.text(), 'Add Contact Address')
        self.assertEqual(self.window.contacts_widget.count(), 5)
        self.backend.select_contact.assert_not_called()
        self.backend.select_group.assert_not_called()

    def test_draft_removal_clears_only_its_selection_and_preserves_signal_blocking(self) -> None:
        """Removing the current draft produces no intermediate backend selection or altered signal policy."""
        self.window.remove_add_contact_placeholder()
        self.select(self.alice.address)
        self.window.show_add_contact_placeholder('Bob draft', self.bob.address)
        self.window.update_add_contact_placeholder('Updated draft', self.bob.address)
        self.window.remove_add_contact_placeholder()
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.window.select_add_contact_placeholder()
        changed = QSignalSpy(self.window.contacts_widget.currentItemChanged)
        self.window.contacts_widget.blockSignals(True)
        self.window.remove_add_contact_placeholder()
        self.assertTrue(self.window.contacts_widget.signalsBlocked())
        self.window.contacts_widget.blockSignals(False)
        self.assertEqual(changed.count(), 0)
        self.assertIsNone(self.window.selected_address)
        self.assertIsNone(self.window.contacts_widget.currentItem())
        self.assertFalse(self.window.add_contact_placeholder_visible)
        self.assertEqual(self.window.add_contact_placeholder, DraftRecipientPlaceholder())
        self.assertEqual(self.window.contacts_widget.count(), 4)

    def test_draft_is_visible_only_in_its_chosen_existing_profile(self) -> None:
        """Keep draft values without attaching them to another active profile's rows."""
        owner_key = nick_to_profile_pub_key('Work').public_bytes_raw.hex()
        other_key = nick_to_profile_pub_key('Other').public_bytes_raw.hex()
        owner = ProfileDisplay(owner_key, 'Work', self.alice.address, 'Alice', False, False, False, 'UTC', ())
        other = ProfileDisplay(other_key, 'Other', self.bob.address, 'Bob', True, False, False, 'UTC', ())
        self.backend.list_profiles.return_value = [owner, other]
        self.window._contact_profile_choice = ContactProfileChoice(existing_profile_id=owner_key)
        self.assertFalse(self.window.add_contact_placeholder_in_active_profile())
        self.window.show_add_contact_placeholder('Owned draft', self.alice.address)
        self.assertTrue(self.window.add_contact_placeholder_visible)
        self.assertEqual(self.window.contacts_widget.count(), 4)
        self.window.select_add_contact_placeholder()
        self.window.refresh_contacts(emit_selection=False)
        self.assertEqual(self.window.contacts_widget.count(), 4)
        self.backend.list_profiles.return_value = [replace(owner, active=True), replace(other, active=False)]
        self.window.refresh_contacts(emit_selection=False)
        self.assertEqual(self.window.contacts_widget.count(), 5)
        self.assertEqual(self.row(ADD_CONTACT_PLACEHOLDER_ACCOUNT).data(RecipientListDelegate.TITLE_ROLE), 'Owned draft')
        self.window._backend = None
        self.assertFalse(self.window.add_contact_placeholder_in_active_profile())
        self.window._contact_profile_choice = ContactProfileChoice(new_profile_name='Uncommitted profile')
        self.assertTrue(self.window.add_contact_placeholder_in_active_profile())

    def test_return_target_preserves_contact_or_group_and_rejects_missing_targets(self) -> None:
        """Special windows keep the last real target, without replacing it with another pseudo-account."""
        self.window.remember_special_window_return_target()
        self.assertFalse(self.window.special_window_return_available())
        self.select(self.alice.address)
        self.window.remember_special_window_return_target()
        self.assertEqual(self.window.special_window_return_address, self.alice.address)
        self.assertTrue(self.window.special_window_return_available())
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.window.remember_special_window_return_target()
        self.assertEqual(self.window.special_window_return_address, self.alice.address)
        self.window.set_special_window_return_target(ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.assertFalse(self.window.special_window_return_available())
        self.window.set_special_window_return_target('removed-contact')
        self.assertFalse(self.window.special_window_return_available())
        selector = self.window.group_selector(self.group.group_id)
        self.select(selector)
        self.window.remember_special_window_return_target()
        self.assertTrue(self.window.special_window_return_available())
        self.window.set_special_window_return_target(self.window.group_selector('removed-group'))
        self.assertFalse(self.window.special_window_return_available())

    def test_recipient_queries_use_cached_identity_and_handle_stale_or_special_selection(self) -> None:
        """Names and backend recipients come from the selected full account, never the visible row label."""
        removed_address  = create_contact('Removed').onion_address
        removed_group_id = GroupID(b'ijkl').hr_value
        group_id         = GroupID.from_string(self.group.group_id)
        empty_group_id   = GroupID.from_string(self.empty.group_id)

        for address, recipient, name, empty in ((None, None, '', False),
                                                 (SYSTEM_LOG_ACCOUNT, None, '', False),
                                                 (self.alice.address, self.alice.address, 'Alice', False),
                                                 (self.bob.address, self.bob.address, 'Bob', False),
                                                 (removed_address, None, '', False),
                                                 (self.window.group_selector(self.group.group_id), group_id, 'Alice', False),
                                                 (self.window.group_selector(self.empty.group_id), empty_group_id, 'Empty', True),
                                                 (self.window.group_selector(removed_group_id), None, '', False)):
            with self.subTest(address=address):
                self.window.set_selected_recipient(address)
                self.assertEqual(self.window.selected_backend_recipient(), recipient)
                self.assertEqual(self.window.selected_recipient_name(), name)
                self.assertEqual(self.window.selected_group_is_empty(), empty)
        self.assertIs(self.window.contact_for_address(self.alice.address), self.alice)
        self.assertIsNone(self.window.contact_for_address('removed'))
        self.assertIs(self.window.group_for_id(self.group.group_id), self.group)
        self.assertIsNone(self.window.group_for_id('removed'))
        self.assertEqual(self.window.backend_recipient(self.alice.address), self.alice.address)
        self.assertEqual(self.window.backend_recipient(self.window.group_selector(self.group.group_id)), group_id)
        self.assertFalse(self.window.is_group_selector(None))
        self.assertFalse(self.window.is_group_selector(self.bob.address))
        self.assertTrue(self.window.is_system_log_address(SYSTEM_LOG_ACCOUNT))
        updated = replace(self.group, name='Saved group name')
        self.window.apply_group_display(updated)
        self.assertIs(self.window.groups_by_id[self.group.group_id], updated)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_refresh_restores_full_address_and_emits_one_stable_selection(self) -> None:
        """Reordered snapshots restore Bob by account, after rows and caches are ready."""
        self.backend.list_contacts.return_value = [self.bob, self.alice]
        changed = QSignalSpy(self.window.contacts_widget.currentItemChanged)
        self.window.refresh_contacts(select_address=self.bob.address)
        self.assertEqual(changed.count(), 1)
        self.assertIs(self.window.contacts_widget.currentItem(), self.row(self.bob.address))
        self.backend.select_contact.assert_called_once_with(self.bob.address, queue_receiver=None)
        self.backend.select_group.assert_not_called()
        self.assertEqual(self.window.selected_address, self.bob.address)
        self.assertIs(self.window.contacts_by_address[self.alice.address], self.alice)

    def test_refresh_without_profiles_preserves_profile_rows_and_selected_contact(self) -> None:
        """Reload recipients without querying profiles or replacing their selected row."""
        profile_id = nick_to_profile_pub_key('Work').public_bytes_raw.hex()
        profile = ProfileDisplay(profile_id, 'Work', self.alice.address, 'Alice', True, False, False, 'UTC', ())
        self.backend.list_profiles.return_value = [profile]
        self.window.refresh_contacts(select_address=self.bob.address)
        profile_item = self.window._profiles.currentItem()
        self.backend.list_profiles.reset_mock()
        self.backend.select_contact.reset_mock()
        self.backend.list_contacts.return_value = [replace(self.bob, nick='Robert'), self.alice]
        profile_changed = QSignalSpy(self.window._profiles.currentItemChanged)
        contact_changed = QSignalSpy(self.window.contacts_widget.currentItemChanged)
        self.window.refresh_contacts(emit_selection=False, refresh_profiles=False)
        self.backend.list_profiles.assert_not_called()
        self.backend.select_profile.assert_not_called()
        self.backend.select_contact.assert_not_called()
        self.assertIs(self.window._profiles.currentItem(), profile_item)
        self.assertEqual(self.window.selected_address, self.bob.address)
        self.assertIs(self.window.contacts_widget.currentItem(), self.row(self.bob.address))
        self.assertEqual(self.row(self.bob.address).data(RecipientListDelegate.TITLE_ROLE), 'Robert')
        self.assertEqual(profile_changed.count(), 0)
        self.assertEqual(contact_changed.count(), 0)

    def test_refresh_blocks_callbacks_when_requested_and_preserves_existing_signal_block(self) -> None:
        """A read-only refresh can move a row without queueing a new recipient selection."""
        self.window.refresh_contacts(select_address=self.alice.address, emit_selection=False)
        self.backend.select_contact.assert_not_called()
        self.assertIs(self.window.contacts_widget.currentItem(), self.row(self.alice.address))
        self.window.contacts_widget.blockSignals(True)
        self.window.refresh_contacts(select_address=self.bob.address)
        self.assertTrue(self.window.contacts_widget.signalsBlocked())
        self.window.contacts_widget.blockSignals(False)
        self.backend.select_contact.assert_not_called()
        self.assertIs(self.window.contacts_widget.currentItem(), self.row(self.bob.address))

    def test_refresh_replaces_stale_cache_and_clears_a_deleted_selected_recipient(self) -> None:
        """A deleted Alice selection cannot silently become Bob because he now occupies her row."""
        self.select(self.alice.address)
        self.backend.list_contacts.return_value = [self.bob]
        self.backend.list_groups.return_value = []
        self.window.refresh_contacts()
        self.assertEqual(self.window.contacts_widget.count(), 1)
        self.assertNotIn(self.alice.address, self.window.contacts_by_address)
        self.assertEqual(self.window.groups_by_id, {})
        self.assertIsNone(self.window.selected_address)
        self.assertEqual(self.window.conversation_title.text(), 'No contact selected')
        self.assertEqual(self.backend.select_contact.call_count, 1)

    def test_refresh_restores_group_draft_and_system_log_through_their_own_routes(self) -> None:
        """Restore groups by selector, drafts as GUI rows and the system log without a physical row."""
        self.window.refresh_contacts(select_address=self.window.group_selector(self.group.group_id))
        self.backend.select_group.assert_called_once_with(self.group.group_id, queue_receiver=None)
        self.window.show_add_contact_placeholder('Draft Bob', self.bob.address)
        self.window.refresh_contacts(select_address=ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.assertEqual(self.window.selected_address, ADD_CONTACT_PLACEHOLDER_ACCOUNT)
        self.assertEqual(self.window.contacts_widget.count(), 5)
        self.window.refresh_contacts(select_address=self.alice.address, emit_selection=False)
        self.assertEqual(self.window.contacts_widget.count(), 5)
        with patch.object(ContactSelectionMixin, 'select_system_log') as log:
            self.window.refresh_contacts(select_address=SYSTEM_LOG_ACCOUNT)
            log.assert_called_once_with()
        self.assertEqual(self.backend.select_contact.call_count, 0)

    def test_pre_backend_refresh_clears_rows_and_preserves_signal_state(self) -> None:
        """Startup without a backend exposes no stale recipients or draft database rows."""
        self.window._backend = None
        self.window.contacts_widget.blockSignals(True)
        self.window.refresh_contacts()
        self.assertEqual(self.window.contacts_widget.count(), 0)
        self.assertEqual(self.window.contacts_by_address, {})
        self.assertTrue(self.window.contacts_widget.signalsBlocked())
        self.window.contacts_widget.blockSignals(False)

    def test_confirmed_blocking_updates_selected_composer_from_single_and_batch_displays(self) -> None:
        """Refresh the selected contact's restrictions and row marker in both directions."""
        self.select(self.alice.address)
        for batch in (False, True):
            for blocked in (True, True, False):
                with self.subTest(batch=batch, blocked=blocked):
                    updated = replace(self.alice, is_blocked=blocked)
                    if batch:
                        self.window.apply_contact_displays([updated, self.bob])
                    else:
                        self.window.apply_contact_display(updated)

                    self.assertIs(self.window.contacts_by_address[self.alice.address], updated)
                    self.assertIs(self.window.contacts_by_address[self.bob.address], self.bob)
                    self.assertEqual(self.window.selected_address, self.alice.address)
                    self.assertEqual(self.row(self.alice.address).data(RecipientListDelegate.TITLE_ROLE),
                                     '🛇 Alice' if blocked else 'Alice')
                    self.assertEqual(self.row(self.bob.address).data(RecipientListDelegate.TITLE_ROLE), 'Bob')
                    self.assertEqual(self.window.message_input.isEnabled(), not blocked)
                    self.assertEqual(self.window.send_button.isEnabled(), not blocked)
                    self.assertEqual(self.window.file_button.isEnabled(), not blocked)
                    self.assertEqual(self.window.message_input.placeholderText(),
                                     'Contact is currently blocked, no messages can be sent.' if blocked else 'Message')
        self.backend.send_message.assert_not_called()
        self.backend.send_file.assert_not_called()

    def test_contact_updates_route_header_by_address_and_batch_updates_keep_other_rows(self) -> None:
        """Alice's updated nickname cannot overwrite Bob or an identically named group."""
        self.window.apply_contact_display(replace(self.alice, nick='Alicia'))
        self.assertEqual(self.row(self.alice.address).data(RecipientListDelegate.TITLE_ROLE), 'Alice')
        self.select(self.alice.address)
        updated = replace(self.alice, nick='Confirmed Alice')
        self.window.apply_contact_display(updated)
        self.assertIs(self.window.contacts_by_address[self.alice.address], updated)
        self.assertEqual(self.row(self.alice.address).data(RecipientListDelegate.TITLE_ROLE), 'Confirmed Alice')
        self.assertEqual(self.window.conversation_title.text(), 'Confirmed Alice')
        self.window.show_add_contact_placeholder('Draft', '')
        self.window.apply_contact_displays([replace(self.alice, nick='Batch Alice'), replace(self.bob, nick='Batch Bob')])
        self.assertEqual(self.row(self.alice.address).data(RecipientListDelegate.TITLE_ROLE), 'Batch Alice')
        self.assertEqual(self.row(self.bob.address).data(RecipientListDelegate.TITLE_ROLE), 'Batch Bob')
        self.assertEqual(self.window.conversation_title.text(), 'Batch Alice')
        self.assertEqual(self.row(self.window.group_selector(self.group.group_id)).data(RecipientListDelegate.TITLE_ROLE), 'Alice')
        self.assertEqual(self.row(ADD_CONTACT_PLACEHOLDER_ACCOUNT).data(RecipientListDelegate.TITLE_ROLE), 'Draft')
        self.window.set_selected_recipient(None)
        self.window.apply_contact_displays([])
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.window.apply_contact_displays([])
        self.window.set_selected_recipient(self.window.group_selector(self.group.group_id))
        self.window.apply_contact_displays([])
        self.window.set_selected_recipient('removed-contact')
        self.window.apply_contact_displays([])


if __name__ == '__main__':
    unittest.main()
