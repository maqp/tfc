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
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.group_id import GroupID
from src.common.entities.profile import ProfileScheduleRow
from src.common.statics import FieldLength, KexStatus
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.conversation_pane.forward_message_panel import ForwardMessagePanel
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX
from tests.factories import create_contact, nick_to_profile_pub_key


class TestForwardMessagePanel(unittest.TestCase):
    """Protect profile-scoped browsing, confirmation controls and source expiry."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt while the real navigation widgets and timers are alive."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Provide profiles with available and unavailable recipients."""
        self.work = nick_to_profile_pub_key('Work')
        self.home = nick_to_profile_pub_key('Home')
        self.work_id = self.work.public_bytes_raw.hex()
        self.home_id = self.home.public_bytes_raw.hex()

        self.alice   = contact_display_from_contact(create_contact(profile_pub_key=self.work))
        self.pending = contact_display_from_contact(create_contact('Pending', profile_pub_key=self.work,
                                                                    kex_status=KexStatus.PUB_KEY_PENDING))
        self.bob     = contact_display_from_contact(create_contact('Bob', profile_pub_key=self.home))
        self.group   = GroupDisplay('Work room', GroupID(b'GRP1').hr_value, (self.alice.address,), True, False)
        self.empty   = replace(self.group, name='Empty room', group_id=GroupID(b'GRP2').hr_value, member_addresses=())

        self.rows = [ProfileDisplay(self.work_id, 'Work', self.work.onion_address, 'U:work', True, False, True,
                                    'Europe/Helsinki', (ProfileScheduleRow(),) * 7),
                     ProfileDisplay(self.home_id, 'Home', self.home.onion_address, 'U:home', False, True, False,
                                    'America/New_York', (ProfileScheduleRow(),) * 7)]
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.list_profiles.return_value = self.rows
        self.backend.get_profile_public_key.side_effect = {self.work_id: self.work, self.home_id: self.home}.__getitem__
        self.backend.list_contacts.side_effect = lambda profile: [self.alice, self.pending] if profile == self.work else [self.bob]
        self.backend.list_groups.side_effect = lambda profile: [self.group, self.empty] if profile == self.work else []
        self.panels: list[ForwardMessagePanel] = []

    def tearDown(self) -> None:
        """Stop timers, release captured text and delete native widgets."""
        for panel in self.panels:
            panel.dismiss()
            panel.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def open_panel(self,
                   *,
                   settings  : O[GuiDisplaySettings] = None,
                   delete_at : int                   = 0,
                   ) -> ForwardMessagePanel:
        """Show the actual panel with an exact forwarding copy."""
        panel = ForwardMessagePanel(self.backend, settings or GuiDisplaySettings(), lambda: ACCENT,
                                    '  Source\n<tag> & 🧅  ', delete_at=delete_at)
        self.panels.append(panel)
        panel.resize(650, 450)
        panel.show()
        self.app.processEvents()
        return panel

    def test_header_replaces_navigation_actions_and_starts_without_a_destination(self) -> None:
        """Expose only forwarding controls while keeping the familiar profile/list layout."""
        panel = self.open_panel()
        self.assertEqual(panel.title.text(), 'Select Contact or Group to Forward The Message to')
        self.assertEqual(panel.header_layout.count(), 3)
        for index, widget in enumerate((panel.title, panel.cancel_button, panel.ok_button)):
            item = panel.header_layout.itemAt(index)
            assert item is not None
            self.assertIs(item.widget(), widget)
        self.assertTrue(panel.system_log_button.isHidden())
        self.assertTrue(panel.add_button.isHidden())
        self.assertEqual(panel.profiles.currentRow(), 0)
        self.assertEqual(panel.contacts.count(), 4)
        self.assertIsNone(panel.contacts.currentItem())
        self.assertFalse(panel.ok_button.isEnabled())
        self.assertEqual(panel.ok_button.property('readyToSend'), 'false')
        self.assertTrue(panel.notice.isHidden())
        self.assertFalse(panel._expiry_timer.isActive())

    def test_identifier_preferences_match_profile_contact_and_group_rows(self) -> None:
        """Show optional metadata only in the list scopes selected by display settings."""
        for visible in (True, False):
            with self.subTest(visible=visible):
                settings = GuiDisplaySettings(
                    show_truncated_profile_address_in= (ProfileAddressVisibility.PROFILE_LIST if visible
                                                          else ProfileAddressVisibility.HIDDEN),
                    show_truncated_address_in= (SecondaryIdentifierVisibility.CONTACT_LIST if visible
                                                          else SecondaryIdentifierVisibility.HEADER),
                    show_group_id_in                  = (SecondaryIdentifierVisibility.BOTH_VIEWS if visible
                                                          else SecondaryIdentifierVisibility.HIDDEN))
                panel = self.open_panel(settings=settings)
                self.assertEqual(panel.profiles.item(0).data(RecipientListDelegate.META_ROLE),
                                 'U:work' if visible else '')
                self.assertEqual(panel.contacts.item(0).data(RecipientListDelegate.META_ROLE),
                                 self.alice.address[:FieldLength.ONION_ADDRESS_TRUNC] if visible else '')
                self.assertEqual(panel.contacts.item(2).data(RecipientListDelegate.META_ROLE),
                                 self.group.group_id if visible else '')
                self.assertEqual(panel.profiles.item(1).data(RecipientListDelegate.STATUS_ROLE), True)
                self.assertEqual(panel.contacts.item(2).data(RecipientListDelegate.TITLE_ROLE), 'Work room')

    def test_profile_browsing_is_read_only_and_clears_the_previous_destination(self) -> None:
        """List only the chosen owner's recipients without committing the main selection."""
        panel = self.open_panel()
        panel.contacts.setCurrentRow(0)
        self.assertTrue(panel.ok_button.isEnabled())
        panel.profiles.setCurrentRow(1)
        self.assertEqual(panel.contacts.count(), 1)
        self.assertEqual(panel.contacts.item(0).data(Qt.ItemDataRole.UserRole), self.bob.address)
        self.assertIsNone(panel.contacts.currentItem())
        self.assertFalse(panel.ok_button.isEnabled())
        self.backend.get_profile_public_key.assert_called_with(self.home_id)
        self.backend.list_contacts.assert_called_with(self.home)
        self.backend.list_groups.assert_called_with(self.home)
        self.backend.select_profile.assert_not_called()
        self.backend.select_contact.assert_not_called()

    def test_contact_and_group_confirmation_emit_the_profile_and_exact_selector(self) -> None:
        """Emit one confirmed recipient without sending or mutating the captured body."""
        panel = self.open_panel()
        selected = QSignalSpy(panel.recipient_selected)
        for row, selector in ((0, self.alice.address), (2, GROUP_SELECTOR_PREFIX + self.group.group_id)):
            with self.subTest(selector=selector):
                panel.contacts.setCurrentRow(row)
                self.assertTrue(panel.ok_button.isEnabled())
                self.assertEqual(panel.ok_button.property('readyToSend'), 'true')
                panel.ok_button.click()
                self.assertEqual(selected.at(selected.count() - 1), [self.work_id, selector])
        self.assertEqual(selected.count(), 2)
        self.assertEqual(panel.message_text, '  Source\n<tag> & 🧅  ')
        self.backend.send_message.assert_not_called()

    def test_pending_contacts_empty_groups_and_missing_choices_cannot_confirm(self) -> None:
        """Require an explicit destination that can receive a message."""
        panel = self.open_panel()
        selected = QSignalSpy(panel.recipient_selected)
        panel.submit()
        for row in (1, 3):
            with self.subTest(row=row):
                self.assertNotIn(Qt.ItemFlag.ItemIsEnabled, panel.contacts.item(row).flags())
                panel.contacts.setCurrentRow(row)
                self.assertFalse(panel.ok_button.isEnabled())
                panel.submit()
        panel.contacts.setCurrentRow(0)
        panel.ok_button.setEnabled(False)
        panel.submit()
        panel.profiles.clear()
        panel.submit()
        self.assertEqual(panel.contacts.count(), 0)
        self.assertEqual(selected.count(), 0)

    def test_missing_active_profile_falls_back_to_the_first_row(self) -> None:
        """Keep browsing available when the backend lists no active owner."""
        self.backend.list_profiles.return_value = [replace(row, active=False) for row in self.rows]
        panel = self.open_panel()
        self.assertEqual(panel.profiles.currentRow(), 0)
        self.assertEqual(panel.contacts.count(), 4)

    def test_no_profiles_and_empty_profiles_show_no_selectable_destination(self) -> None:
        """Handle an empty owner list and an owner with no contacts or groups."""
        self.backend.list_profiles.return_value = []
        panel = self.open_panel()
        panel.submit()
        self.assertEqual(panel.profiles.count(), 0)
        self.assertFalse(panel.ok_button.isEnabled())

        self.backend.list_profiles.return_value = self.rows
        self.backend.list_contacts.side_effect = None
        self.backend.list_contacts.return_value = []
        self.backend.list_groups.side_effect = None
        self.backend.list_groups.return_value = []
        empty = self.open_panel()
        self.assertEqual(empty.notice.text(), 'No contacts or groups in this profile.')
        self.assertFalse(empty.notice.isHidden())
        self.assertFalse(empty.ok_button.isEnabled())

    def test_profile_lookup_failure_clears_stale_recipients_and_reports_the_error(self) -> None:
        """Keep another owner's rows from surviving a failed profile switch."""
        panel = self.open_panel()
        panel.contacts.setCurrentRow(0)
        self.backend.get_profile_public_key.side_effect = ValueError('Profile removed')
        panel.profiles.setCurrentRow(1)
        self.assertEqual(panel.contacts.count(), 0)
        self.assertFalse(panel.ok_button.isEnabled())
        self.assertEqual(panel.notice.text(), 'Profile removed')
        self.assertFalse(panel.notice.isHidden())
        panel.show_notice('')
        self.assertTrue(panel.notice.isHidden())

    def test_cancel_and_escape_request_dismissal_while_other_keys_keep_navigation(self) -> None:
        """Route cancellation to the owner and preserve ordinary widget key handling."""
        panel = self.open_panel()
        canceled = QSignalSpy(panel.canceled)
        panel.cancel_button.click()
        escape = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier)
        escape.ignore()
        panel.keyPressEvent(escape)
        self.assertTrue(escape.isAccepted())
        self.assertEqual(canceled.count(), 2)

        ordinary = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_A, Qt.KeyboardModifier.NoModifier)
        with patch.object(QWidget, 'keyPressEvent') as navigation:
            panel.keyPressEvent(ordinary)
        navigation.assert_called_once_with(ordinary)
        self.assertEqual(canceled.count(), 2)

    def test_timer_and_submit_enforce_the_original_deadline(self) -> None:
        """Reject an expired source and release its copy when the owner dismisses it."""
        with patch('src.gui.transmitter.main_window.conversation_pane.forward_message_panel.time.time',
                   return_value=100) as clock:
            panel = self.open_panel(delete_at=101)
            expired = QSignalSpy(panel.expired)
            selected = QSignalSpy(panel.recipient_selected)
            self.assertTrue(panel._expiry_timer.isActive())
            self.assertEqual(panel._expiry_timer.interval(), 250)
            panel._check_expiry()
            self.assertEqual(expired.count(), 0)
            panel.contacts.setCurrentRow(0)
            clock.return_value = 101
            panel._expiry_timer.timeout.emit()
            panel.submit()
            self.assertEqual(expired.count(), 2)
            self.assertEqual(selected.count(), 0)
            panel.dismiss()
            self.assertFalse(panel._expiry_timer.isActive())
            self.assertEqual(panel.message_text, '')

    def test_untimed_source_does_not_expire(self) -> None:
        """Leave ordinary messages available when there is no deletion deadline."""
        panel = self.open_panel()
        expired = QSignalSpy(panel.expired)
        panel._check_expiry()
        self.assertEqual(expired.count(), 0)


if __name__ == '__main__':
    unittest.main()
