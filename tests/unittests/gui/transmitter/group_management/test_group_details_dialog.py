"""Test existing-group editing, authentication previews and exact backend binding."""

import os
import unittest

from dataclasses import replace
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import SoftError, ValidationError
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.group_details_dialog import GroupDetailDialog
from src.gui.transmitter.group_management.group_member_selection import GroupMemberCard
from src.gui.transmitter.settings.settings_models import SettingChangePreview
from src.gui.transmitter.statics import NICK_MAX_LENGTH
from tests.factories import create_contact


class TestGroupDetailDialog(unittest.TestCase):
    """Keep edits, action requests, and saved results bound to the original group ID."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for real popover controls and member timers."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create distinct accounts, including a contact ineligible for group traffic."""
        self.owner = QWidget()
        self.owner.resize(900, 800)
        self.contacts = [replace(contact_display_from_contact(create_contact(name)), can_be_group_member=True)
                         for name in ('Alice', 'Bob', 'Carol', 'Dave', 'Eve')]
        self.alice, self.bob, self.carol, self.dave, self.eve = self.contacts
        self.pending = replace(contact_display_from_contact(create_contact('Pending')), can_be_group_member=False)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.list_contacts.return_value = [*self.contacts, self.pending]
        self.group = GroupDisplay('Friends', 'GROUP123', (self.alice.address,), True, False)
        self.dialog = GroupDetailDialog(self.owner, self.backend, self.group, accent_color='#123456')

    def tearDown(self) -> None:
        """Delete the popover and cancel pending card timers."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def toggle(self, address: str) -> None:
        """Click the actual member card carrying one full account."""
        card = next(card for card in self.dialog.findChildren(GroupMemberCard) if card._address == address)
        toggled = QSignalSpy(card.toggled)
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        card._toggle_timer.start(0)
        self.assertTrue(toggled.wait(1000))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_editor_uses_group_snapshot_without_saving_or_requesting_removal(self) -> None:
        """The editor restores the supplied identity, preferences and membership before any action."""
        self.assertEqual(self.dialog.windowTitle(), 'Group Details')
        self.assertEqual(self.dialog.group_id, self.group.group_id)
        self.assertEqual(self.dialog._name.text(), self.group.name)
        self.assertEqual(self.dialog._name.maxLength(), NICK_MAX_LENGTH)
        self.assertTrue(self.dialog._log_messages.isChecked())
        self.assertFalse(self.dialog._notifications.isChecked())
        self.assertIs(self.dialog.content, self.dialog._content)
        self.assertIs(self.dialog.save_button, self.dialog._save_button)
        self.assertIs(self.dialog.remove_button, self.dialog._remove_button)
        self.assertIsNone(self.dialog.updated_group)
        self.assertEqual(self.dialog.remove_button.property('variant'), 'danger')
        self.assertEqual(self.dialog.remove_button.sizeHint().height(), self.dialog.save_button.sizeHint().height())
        self.assertIsInstance(self.dialog._settings_row.layout(), QHBoxLayout)
        self.assertNotIn(self.group.group_id, [label.text() for label in self.dialog.findChildren(QLabel)])
        self.assertEqual(self.dialog._member_scroll.verticalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.assertEqual(self.dialog._member_scroll.horizontalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        cards = self.dialog.findChildren(GroupMemberCard)
        self.assertEqual([card._address for card in cards], [contact.address for contact in [*self.contacts, self.pending]])
        self.assertEqual([card.property('selected') for card in cards], ['true', 'false', 'false', 'false', 'false', 'false'])
        self.assertFalse(cards[-1].isEnabled())
        self.assertEqual(self.dialog.protected_setting_changes(), ())
        self.backend.change_group_details.assert_not_called()

    def test_focus_selects_name_and_feedback_remains_literal(self) -> None:
        """Operation feedback cannot interpret markup, and rename focus selects the existing local name."""
        self.owner.show()
        self.dialog.show()
        self.app.processEvents()
        self.dialog.focus_name()
        self.assertTrue(self.dialog._name.hasFocus())
        self.assertEqual(self.dialog._name.selectedText(), self.group.name)
        self.dialog.set_status('<b>Authentication canceled.</b>')
        self.assertEqual(self.dialog._status.text(), '<b>Authentication canceled.</b>')
        self.assertEqual(self.dialog._status.textFormat(), Qt.TextFormat.PlainText)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_member_clicks_add_and_remove_exact_addresses_without_selecting_ineligible_contacts(self) -> None:
        """Selecting Bob and removing Alice cannot retain Alice under Bob's card or admit an unusable key."""
        self.toggle(self.bob.address)
        self.toggle(self.alice.address)
        self.assertEqual(self.dialog._selected_addresses, {self.bob.address})
        blocked = next(card for card in self.dialog.findChildren(GroupMemberCard) if card._address == self.pending.address)
        QTest.mouseClick(blocked, Qt.MouseButton.LeftButton)
        self.assertFalse(blocked._toggle_timer.isActive())
        self.assertNotIn(self.pending.address, self.dialog._selected_addresses)
        self.backend.change_group_details.assert_not_called()

    def test_cancel_closes_without_applying_edits(self) -> None:
        """Cancelling a modified draft cannot apply a rename or membership change."""
        self.dialog._name.setText('Edited')
        self.toggle(self.bob.address)
        rejected = QSignalSpy(self.dialog.rejected)
        cancel = next(button for button in self.dialog.findChildren(type(self.dialog.save_button))
                      if button.text() == 'Cancel')
        cancel.click()
        self.assertEqual(rejected.count(), 1)
        self.backend.change_group_details.assert_not_called()
        self.assertIsNone(self.dialog.updated_group)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_save_and_removal_request_only_the_original_group_and_do_not_apply_directly(self) -> None:
        """Action requests leave authentication to the owner and retain group ID after a draft rename."""
        other = GroupDetailDialog(self.owner, self.backend, replace(self.group, group_id='OTHER123'))
        saved, other_saved = QSignalSpy(self.dialog.save_requested), QSignalSpy(other.save_requested)
        removed, other_removed = QSignalSpy(self.dialog.remove_requested), QSignalSpy(other.remove_requested)
        self.dialog._name.setText('Other draft name')
        self.dialog.save_button.click()
        self.dialog.remove_button.click()
        self.assertEqual(saved.count(), 1)
        self.assertEqual(saved.at(0), [])
        self.assertEqual(removed.count(), 1)
        self.assertEqual(removed.at(0), [self.group.group_id])
        self.assertEqual(other_saved.count(), 0)
        self.assertEqual(other_removed.count(), 0)
        self.backend.change_group_details.assert_not_called()

    def test_previews_describe_only_changes_in_stable_authentication_order(self) -> None:
        """Authentication sees rename, added members, removed members and preferences with correct old/new values."""
        self.dialog._name.setText('  Friends  ')
        self.assertEqual(self.dialog.protected_setting_changes(), ())
        self.dialog._name.setText('  Edited  ')
        self.toggle(self.bob.address)
        self.toggle(self.alice.address)
        self.dialog._log_messages.click()
        self.dialog._notifications.click()
        self.assertEqual(self.dialog.protected_setting_changes(), (
            SettingChangePreview('Group name', 'Friends', 'Edited'),
            SettingChangePreview('Members added', 'None', 'Bob'),
            SettingChangePreview('Members removed', 'Alice', 'None'),
            SettingChangePreview('Message logging', 'On', 'Off'),
            SettingChangePreview('Unread messages counter', 'Off', 'On')))
        other = GroupDetailDialog(self.owner, self.backend, replace(self.group, log_messages=False, notifications=True))
        other._log_messages.click()
        other._notifications.click()
        self.assertEqual(other.protected_setting_changes(), (
            SettingChangePreview('Message logging', 'Off', 'On'),
            SettingChangePreview('Unread messages counter', 'On', 'Off')))

    def test_membership_summary_sorts_names_limits_long_lists_and_handles_missing_contact_snapshots(self) -> None:
        """Large membership previews remain bounded and existing members absent from contacts retain an address hint."""
        self.assertEqual(self.dialog._member_summary(set()), '')
        self.assertEqual(self.dialog._member_summary({self.carol.address, self.alice.address}), 'Alice, Carol')
        for contact in (self.eve, self.dave, self.carol, self.bob):
            self.toggle(contact.address)
        self.assertEqual(self.dialog.protected_setting_changes(), (
            SettingChangePreview('Members added', 'None', 'Bob, Carol, Dave +1 more'),))
        missing_address = 'z' * 56
        existing = GroupDetailDialog(self.owner, self.backend,
                                     replace(self.group, member_addresses=(missing_address, self.alice.address)))
        self.assertEqual(existing._member_summary(set(existing._group.member_addresses)), 'Alice, zzzzz')
        self.assertEqual(existing.protected_setting_changes(), ())

    def test_apply_changes_passes_original_group_id_and_exact_draft_values(self) -> None:
        """Save using the bound ID and keep the group returned by the backend."""
        self.dialog._name.setText('  Edited  ')
        self.toggle(self.bob.address)
        self.toggle(self.alice.address)
        self.dialog._log_messages.click()
        self.dialog._notifications.click()
        updated = GroupDisplay('Saved name', self.group.group_id, (self.bob.address,), False, True)
        self.backend.change_group_details.return_value = updated
        accepted = QSignalSpy(self.dialog.accepted)
        self.assertTrue(self.dialog.apply_changes())
        self.backend.change_group_details.assert_called_once_with(self.group.group_id, '  Edited  ', [self.bob.address],
                                                                  log_messages=False, notifications=True,
                                                                  show_message_preview=False)
        self.assertIs(self.dialog.updated_group, updated)
        self.assertEqual(accepted.count(), 1)

    def test_backend_rejection_retains_draft_and_allows_retry(self) -> None:
        """Stale contact, invalid name and Traffic Masking failures cannot become a successful save."""
        self.dialog._name.setText('Edited')
        self.toggle(self.bob.address)
        accepted = QSignalSpy(self.dialog.accepted)
        errors = (KeyError('Contact disappeared'), ValidationError('<b>Invalid name</b>'),
                  SoftError('Traffic Masking enabled', output=False))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.backend.change_group_details.side_effect = error
                self.assertFalse(self.dialog.apply_changes())
                self.assertIsNone(self.dialog.updated_group)
                self.assertEqual(self.dialog._status.text(), str(error))
                self.assertEqual(accepted.count(), 0)
                self.assertEqual(self.dialog._selected_addresses, {self.alice.address, self.bob.address})
                self.assertEqual(self.dialog._name.text(), 'Edited')
        self.backend.change_group_details.side_effect = None
        addresses = sorted([self.alice.address, self.bob.address])
        updated = replace(self.group, name='Edited', member_addresses=tuple(addresses))
        self.backend.change_group_details.return_value = updated
        self.assertTrue(self.dialog.apply_changes())
        self.assertIs(self.dialog.updated_group, updated)
        self.assertEqual(accepted.count(), 1)
        self.assertEqual(self.backend.change_group_details.call_count, 4)
        self.backend.change_group_details.assert_called_with(self.group.group_id, 'Edited', addresses,
                                                           log_messages=True, notifications=False,
                                                           show_message_preview=False)

    def test_preview_restores_snapshot_and_saves_both_values_only_after_apply(self) -> None:
        """Keep each preview draft bound to its group and display the backend's result."""
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.backend.change_group_details.reset_mock()
                group   = replace(self.group, show_message_preview=not enabled)
                updated = replace(group, show_message_preview=enabled)
                dialog  = GroupDetailDialog(self.owner, self.backend, group)
                self.backend.change_group_details.return_value = updated
                self.assertEqual(dialog._show_message_preview.isChecked(), not enabled)
                self.assertEqual(dialog._show_message_preview.accessibleName(), 'Show message preview')
                self.assertEqual(dialog.protected_setting_changes(), ())

                dialog._show_message_preview.click()
                self.assertEqual(dialog.protected_setting_changes(), (
                    SettingChangePreview('Message preview', 'Off' if enabled else 'On', 'On' if enabled else 'Off'),))
                self.assertEqual(self.dialog._show_message_preview.isChecked(), self.group.show_message_preview)
                requested = QSignalSpy(dialog.save_requested)
                dialog.save_button.click()
                self.assertEqual(requested.count(), 1)
                self.backend.change_group_details.assert_not_called()

                self.assertTrue(dialog.apply_changes())
                self.backend.change_group_details.assert_called_once_with(
                    group.group_id, group.name, list(group.member_addresses),
                    log_messages=True, notifications=False, show_message_preview=enabled)
                self.assertIs(dialog.updated_group, updated)
