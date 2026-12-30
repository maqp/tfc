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

"""Test contact-card workflows with real menus, recipient pickers and window state."""

import os
import unittest

from dataclasses import replace
from typing import cast, ClassVar
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QSignalBlocker, Qt
from PySide6.QtWidgets import QApplication, QListWidgetItem, QMenu, QPushButton, QWidgetAction

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import group_display_from_group, GroupDisplay
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.types_custom import BoolLogMessages, BoolShowNotifications, IntOrderNoPinned
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_sharing.share_contact_dialog import ShareContactDialog
from src.gui.transmitter.main_window.conversation_pane.contact_selection import ContactSelectionMixin
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.shared_ui_infrastructure.contact_list_mixin import ContactListMixin
from tests.factories import create_contact, nick_to_profile_pub_key


class TestContactSharingMixin(unittest.TestCase):
    """Preserve the selected account IDs from the menu through the backend call."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep Qt running while the test windows open and close."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Prepare a real window with a process-free backend boundary and distinct contacts."""
        self.window = TransmitterMainWindow()
        self.window.resize(1100, 850)
        self.shared = contact_display_from_contact(create_contact())
        self.bob = replace(contact_display_from_contact(create_contact('Bob')), can_be_group_member=True)
        self.carol = replace(contact_display_from_contact(create_contact('Carol')), can_be_group_member=True)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Work')
        self.backend.settings = Mock(traffic_masking=False, auth_share_contact=False)
        self.backend.share_contact_card.return_value = 2
        self.window._backend = self.backend
        self.window._contacts_by_address = {contact.address: contact for contact in (self.shared, self.bob, self.carol)}
        self.group = GroupDisplay('Friends', 'ABCD1234', (self.bob.address, self.carol.address), False, True)
        self.window._groups_by_id = {self.group.group_id: self.group}
        # Conversation rendering is a separate workflow; populate its visible rows without selecting them.
        with QSignalBlocker(self.window.contacts_widget):
            self.window.contacts_widget.clear()
            for selector, title in ((self.shared.address, self.shared.nick), (self.bob.address, self.bob.nick),
                                    ('group:ABCD1234', 'Friends'), ('deleted-address', 'Deleted')):
                item = QListWidgetItem(title)
                item.setData(Qt.ItemDataRole.UserRole, selector)
                self.window.contacts_widget.addItem(item)
        self.window.set_selected_recipient(self.shared.address)
        # Keep real list-to-state selection, but stop at the separate transcript/backend workflow.
        renderer = patch.object(self.window, self.window._select_contact_recipient.__name__)
        renderer.start()
        self.addCleanup(renderer.stop)
        self.window.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Close owned surfaces before deleting the window and its queued events."""
        self.window.close_share_contact_popover()
        menu = self.window.contact_context_menu
        if menu is not None:
            menu.close()
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def open_picker(self) -> ShareContactDialog:
        """Open the picker for the known shared contact using the real window workflow."""
        self.window._open_share_contact_dialog(self.shared.address)
        picker = cast(ShareContactDialog, self.window._share_contact_popover)
        self.assertIsInstance(picker, ShareContactDialog)
        return picker

    def menu_for_row(self, row: int) -> None:
        """Open a context menu at a real visible item rectangle."""
        item = self.window.contacts_widget.item(row)
        position = self.window.contacts_widget.visualItemRect(item).center()
        self.window.open_contact_context_menu(position)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_picker_uses_window_accent_and_clamps_geometry_to_available_space(self) -> None:
        """Anchoring near either edge keeps a normal-sized picker inside its owner."""
        self.window.position_share_contact_popover()
        picker = self.open_picker()
        self.assertEqual(picker._current_accent_color(), self.window.accent_color)
        for anchor in (QPoint(-20, -10), QPoint(1090, 840)):
            # noinspection PyUnresolvedReferences
            with self.subTest(anchor=anchor), patch.object(self.window, 'contact_settings_anchor_tip', return_value=anchor):
                self.window.position_share_contact_popover()
                self.assertGreaterEqual(picker.x(), 8)
                self.assertLessEqual(picker.x() + picker.width(), self.window.width() - 8)
                self.assertGreaterEqual(picker.y(), 8)
                self.assertLessEqual(picker.y() + picker.height(), self.window.height() - 8)
                self.assertTrue(picker.isVisible())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_replacement_and_late_close_callbacks_preserve_the_current_surfaces(self) -> None:
        """An old surface's dismissal must never release its replacement."""
        self.window.close_share_contact_popover()
        first = self.open_picker()
        second = self.open_picker()
        self.assertIsNot(first, second)
        self.assertIs(self.window._share_contact_popover, second)
        self.window._clear_share_contact_popover(first)
        self.assertIs(self.window._share_contact_popover, second)
        old_menu, current_menu = QMenu(self.window), QMenu(self.window)
        self.window._contact_context_menu = current_menu
        self.window._clear_contact_context_menu(old_menu)
        self.assertIs(self.window.contact_context_menu, current_menu)
        self.window._clear_contact_context_menu(current_menu)
        self.assertIsNone(self.window.contact_context_menu)
        self.app.processEvents()
        self.window.close_share_contact_popover()
        self.assertIsNone(self.window._share_contact_popover)
        self.backend.share_contact_card.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_context_menu_rejects_empty_group_and_stale_rows(self) -> None:
        """Only a live contact account may produce contact-sharing actions."""
        self.window.open_contact_context_menu(QPoint(-1, -1))
        for row in (2, 3):
            self.menu_for_row(row)
            self.assertIsNone(self.window.contact_context_menu)
        self.backend.share_contact_card.assert_not_called()

    def test_context_actions_capture_the_clicked_contact_and_settings_use_its_selection(self) -> None:
        """Right clicking Bob while Alice is active cannot open Alice's sharing workflow."""
        # noinspection PyUnresolvedReferences
        with patch.object(self.window, '_open_share_contact_dialog') as open_share, \
                patch.object(self.window, 'open_contact_details') as details:
            self.menu_for_row(1)
            menu = cast(QMenu, self.window.contact_context_menu)
            self.assertIsInstance(menu, QMenu)
            self.assertEqual(self.window.contacts_widget.currentItem().data(Qt.ItemDataRole.UserRole), self.bob.address)
            button = next(button for button in menu.findChildren(QPushButton) if button.text() == 'Share this contact to...')
            self.assertTrue(button.isEnabled())
            button.click()
            open_share.assert_called_once_with(self.bob.address)
            self.assertIsNone(self.window.contact_context_menu)
            self.menu_for_row(1)
            menu = cast(QMenu, self.window.contact_context_menu)
            self.assertIsInstance(menu, QMenu)
            next(action for action in menu.actions() if action.text() == 'Open Contact Settings').trigger()
            details.assert_called_once_with()
        self.backend.settings.traffic_masking = True
        self.menu_for_row(0)
        menu = cast(QMenu, self.window.contact_context_menu)
        self.assertIsInstance(menu, QMenu)
        button = next(button for button in menu.findChildren(QPushButton) if button.text() == 'Share this contact to...')
        self.assertFalse(button.isEnabled())
        self.assertEqual(button.toolTip(), 'Disabled during Traffic Masking')

    def test_contact_pin_action_uses_the_clicked_identity_and_current_pinned_state(self) -> None:
        """Offer pin or unpin for Bob and refresh without selecting his conversation again."""
        contact = create_contact('Bob')
        self.backend.contact_list = Mock()
        self.backend.contact_list.get_contact_by_address_or_nick.return_value = contact
        for pinned in (False, True):
            with self.subTest(pinned=pinned), patch.object(ContactListMixin, 'refresh_contacts') as refresh:
                self.window._contacts_by_address[self.bob.address] = replace(
                    self.bob, order_no_pinned=IntOrderNoPinned(1 if pinned else 0))
                self.menu_for_row(1)
                menu = self.window.contact_context_menu
                assert isinstance(menu, QMenu)
                action = next(action for action in menu.actions() if action.text().endswith('Conversation'))
                self.assertEqual(action.text(), 'Unpin Conversation' if pinned else 'Pin Conversation')
                action.trigger()
                self.backend.contact_list.get_contact_by_address_or_nick.assert_called_with(self.bob.address)
                self.backend.set_conversation_pinned.assert_called_with(WindowUID.for_contact(contact), pinned=not pinned)
                refresh.assert_called_once_with(emit_selection=False)
                menu.close()

    def test_group_context_menu_offers_pin_and_delete_actions_and_respects_masking(self) -> None:
        """Resolve groups for pinning and check the group-specific action labels."""
        group = Group(GroupName('Friends'), GroupID(b'FRND'), BoolLogMessages(True), BoolShowNotifications(True),
                      [], Mock(max_number_of_group_members=3), lambda: None, create_contact().profile_pub_key)
        selector = self.window.group_selector(group.group_id.hr_value)
        self.window.contacts_widget.item(2).setData(Qt.ItemDataRole.UserRole, selector)
        self.backend.group_list = Mock()
        self.backend.group_list.get_group_by_id.return_value = group
        for pinned in (False, True):
            with self.subTest(pinned=pinned), patch.object(ContactListMixin, 'refresh_contacts') as refresh, \
                    patch.object(ContactSelectionMixin, '_select_group'):
                group.order_no_pinned = IntOrderNoPinned(1 if pinned else 0)
                self.window._groups_by_id = {group.group_id.hr_value: group_display_from_group(group)}
                self.menu_for_row(2)
                menu = self.window.contact_context_menu
                assert isinstance(menu, QMenu)
                pin_action, delete_action = menu.actions()
                self.assertEqual(pin_action.text(), 'Unpin Conversation' if pinned else 'Pin Conversation')
                assert isinstance(delete_action, QWidgetAction)
                delete_button = delete_action.defaultWidget()
                assert isinstance(delete_button, QPushButton)
                self.assertEqual(delete_button.text(), 'Delete Group')
                pin_action.trigger()
                self.backend.group_list.get_group_by_id.assert_called_with(group.group_id)
                self.backend.set_conversation_pinned.assert_called_with(WindowUID.for_group(group), pinned=not pinned)
                refresh.assert_called_once_with(emit_selection=False)
                menu.close()
        self.backend.settings.traffic_masking = True
        self.menu_for_row(2)
        menu = self.window.contact_context_menu
        assert isinstance(menu, QMenu)
        self.assertFalse(menu.actions()[0].isEnabled())
        self.assertEqual(menu.actions()[0].toolTip(), 'Disabled during Traffic Masking')

    def test_pin_failures_refresh_rows_and_report_the_error_without_changing_selection(self) -> None:
        """Keep unavailable or rejected pinning operations from implying backend success."""
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh:
            self.window._backend = None
            self.window._set_conversation_pinned(self.bob.address, True)
            self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
            refresh.assert_not_called()
        self.window._backend = self.backend
        self.backend.contact_list = Mock()
        self.backend.contact_list.get_contact_by_address_or_nick.return_value = create_contact('Bob')
        errors = [KeyError('missing'), OSError('queue unavailable'), RuntimeError('not ready'),
                  SoftError('pin rejected', output=False), ValidationError('invalid order'), ValueError('invalid ID')]
        for error in errors:
            with self.subTest(error=type(error).__name__), patch.object(ContactListMixin, 'refresh_contacts') as refresh:
                self.backend.set_conversation_pinned.side_effect = error
                self.window._set_conversation_pinned(self.bob.address, True)
                refresh.assert_called_once_with(emit_selection=False)
                self.assertEqual(self.window.status_text, str(error))
                self.assertEqual(self.window.selected_address, self.shared.address)
        self.backend.set_conversation_pinned.reset_mock()
        self.backend.contact_list.get_contact_by_address_or_nick.side_effect = KeyError('removed contact')
        with patch.object(ContactListMixin, 'refresh_contacts') as refresh:
            self.window._set_conversation_pinned(self.bob.address, True)
            refresh.assert_called_once_with(emit_selection=False)
            self.backend.set_conversation_pinned.assert_not_called()
            self.assertEqual(self.window.status_text, str(KeyError('removed contact')))

    def test_open_rejects_missing_backend_masking_and_deleted_contacts(self) -> None:
        """Unavailable backend and stale identities cannot create a recipient picker."""
        self.window._backend = None
        self.window._open_share_contact_dialog(self.shared.address)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._backend = self.backend
        self.backend.settings.traffic_masking = True
        self.window._open_share_contact_dialog(self.shared.address)
        self.assertEqual(self.window.status_text, 'Sharing contacts is disabled during Traffic Masking.')
        self.backend.settings.traffic_masking = False
        self.window._open_share_contact_dialog('deleted-address')
        self.assertEqual(self.window.status_text, 'Contact no longer exists.')
        self.assertIsNone(self.window._share_contact_popover)
        self.backend.share_contact_card.assert_not_called()

    def test_open_selects_the_source_contact_and_stops_if_selection_fails(self) -> None:
        """Keep the picker tied to the requested source account."""
        self.window.set_selected_recipient(self.bob.address)
        # noinspection PyUnresolvedReferences
        with patch.object(self.window, 'select_contact_address', return_value=False) as select:
            self.window._open_share_contact_dialog(self.shared.address)
            select.assert_called_once_with(self.shared.address)
            self.assertIsNone(self.window._share_contact_popover)
        self.menu_for_row(0)
        self.window.set_selected_recipient(self.bob.address)
        # noinspection PyUnresolvedReferences
        with patch.object(self.window, 'close_contact_settings_card') as close_settings:
            self.open_picker()
            self.assertEqual(self.window.selected_address, self.shared.address)
            close_settings.assert_called_with()
            self.assertIsNone(self.window.contact_context_menu)

    def test_accept_dispatches_exact_group_recipients_once_even_if_active_contact_changes(self) -> None:
        """Backend dispatch uses the captured source account, never a later active conversation."""
        picker = self.open_picker()
        picker._recipient_list.setCurrentRow(2)
        self.assertEqual(picker.recipient_addresses, (self.bob.address, self.carol.address))
        self.window.set_selected_recipient(self.carol.address)
        picker._share_button.click()
        self.backend.share_contact_card.assert_called_once_with(self.shared.address, [self.bob.address, self.carol.address])
        self.assertEqual(self.window.status_text, 'Shared Alice with Friends (2 recipients).')
        self.assertIsNone(self.window._share_contact_popover)

    def test_commit_rechecks_backend_and_source_and_reports_single_recipient(self) -> None:
        """A picker cannot share a deleted source or dispatch after its backend disappears."""
        picker = self.open_picker()
        picker._recipient_list.setCurrentRow(0)
        self.window._backend = None
        self.window._share_contact_via_dialog(self.shared.address, picker)
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.window._backend = self.backend
        self.window._share_contact_via_dialog('deleted-address', picker)
        self.assertEqual(self.window.status_text, 'Contact no longer exists.')
        self.backend.share_contact_card.assert_not_called()
        self.backend.share_contact_card.return_value = 1
        self.window._share_contact_via_dialog(self.shared.address, picker)
        self.assertEqual(self.window.status_text, 'Shared Alice with Bob (1 recipient).')
        picker._recipient_list.clearSelection()
        picker._recipient_list.setCurrentRow(-1)
        # The backend owns validation of an empty recipient list; it cannot queue a card.
        self.backend.share_contact_card.side_effect = RuntimeError('No eligible recipients selected.')
        self.window._share_contact_via_dialog(self.shared.address, picker)
        self.assertEqual(self.window.status_text, 'No eligible recipients selected.')

    def test_backend_failures_are_visible_and_a_late_masking_change_is_rejected(self) -> None:
        """Every declared backend failure reaches the status line without a success message."""
        picker = self.open_picker()
        picker._recipient_list.setCurrentRow(0)
        errors = [KeyError('missing contact'), OSError('queue unavailable'), RuntimeError('masking enabled'),
                  SoftError('operation rejected', output=False), ValidationError('invalid recipient')]
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.backend.share_contact_card.side_effect = error
                self.window._share_contact_via_dialog(self.shared.address, picker)
                self.assertEqual(self.window.status_text, str(error))
        self.backend.settings.traffic_masking = True
        self.backend.share_contact_card.side_effect = RuntimeError('Sharing disabled during Traffic Masking')
        picker._share_button.click()
        self.assertEqual(self.window.status_text, 'Sharing disabled during Traffic Masking')

    def test_sharing_waits_for_password_and_retains_the_chosen_recipients(self) -> None:
        """Approval shares the original card and recipients even after selection changes."""
        picker = self.open_picker()
        picker._recipient_list.setCurrentRow(0)
        self.backend.settings.auth_share_contact = True
        self.backend.share_contact_card.return_value = 1
        with patch('src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                   'ActionAuthenticationMixin.open_action_authentication') as authenticate:
            self.window._share_contact_via_dialog(self.shared.address, picker)
            callbacks = authenticate.call_args.kwargs
            self.assertIs(callbacks['anchor'], self.window.conversation_title)
            self.backend.share_contact_card.assert_not_called()
            callbacks['on_rejected']()
            self.assertEqual(self.window.status_text, 'Contact sharing canceled.')
            self.backend.share_contact_card.assert_not_called()
            self.window._share_contact_via_dialog(self.shared.address, picker)
            picker._recipient_list.setCurrentRow(1)
            self.window.set_selected_recipient(self.carol.address)
            authenticate.call_args.kwargs['on_authenticated']()
        self.backend.share_contact_card.assert_called_once_with(self.shared.address, [self.bob.address])
        self.assertEqual(self.window.status_text, 'Shared Alice with Bob (1 recipient).')

    def test_delayed_sharing_approval_rechecks_backend_profile_and_source_contact(self) -> None:
        """A password approval cannot share from an unavailable or different identity."""
        picker = self.open_picker()
        picker._recipient_list.setCurrentRow(0)
        self.backend.settings.auth_share_contact = True
        profile = self.backend.onion_service.profiles.active_profile_pub_key
        cases = (('backend', 'Transmitter backend is not ready'),
                 ('profile', 'Contact sharing aborted: the active profile changed.'),
                 ('contact', 'Contact no longer exists.'))
        for unavailable, expected in cases:
            with self.subTest(unavailable=unavailable), patch(
                    'src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                    'ActionAuthenticationMixin.open_action_authentication') as authenticate:
                self.window._share_contact_via_dialog(self.shared.address, picker)
                if unavailable == 'backend':
                    self.window._backend = None
                elif unavailable == 'profile':
                    self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Other')
                else:
                    del self.window._contacts_by_address[self.shared.address]
                authenticate.call_args.kwargs['on_authenticated']()
                self.backend.share_contact_card.assert_not_called()
                self.assertEqual(self.window.status_text, expected)
                self.window._backend = self.backend
                self.backend.onion_service.profiles.active_profile_pub_key = profile
