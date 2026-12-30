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

from collections.abc import Callable
from dataclasses import replace
from typing import cast
from unittest.mock import Mock, patch, PropertyMock

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QHelpEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact, ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.entities.group_id import GroupID
from src.common.statics import FieldLength, KexStatus
from src.database.db_settings import Settings
from src.gui.common.settings.secondary_identifier_visibility import SecondaryIdentifierVisibility
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import SelectProfileDialog
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_mixin import KeyVerificationMixin
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.group_management.create_group_dialog import CreateGroupDialog
from src.gui.transmitter.main_window.conversation_pane.conversation_header import ConversationHeader
from src.gui.transmitter.main_window.conversation_pane.scheduled_messages import ScheduledMessagesUI
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_ACCOUNT, ADD_CONTACT_PLACEHOLDER_TITLE, SYSTEM_LOG_ACCOUNT
from tests.factories import create_contact, nick_to_profile_pub_key


class TestConversationHeader(unittest.TestCase):
    """Render recipient and trust data from the backend and exercise every header action."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for header buttons and embedded dialog sizing."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create distinct backend-confirmed contact values on a real Transmitter window."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.contacts = cast(dict[str, ContactDisplay], self.window.contacts_by_address)
        self.contacts.update({self.alice.address: self.alice, self.bob.address: self.bob})
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, message_text_contrast=50)
        self.backend.list_contacts.return_value = []
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
        self.window._backend = self.backend
        self.requests: list[str] = []
        self.app.processEvents()

    def tearDown(self) -> None:
        """Drain posted transcript work before deleting the owner window."""
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def record_request(self, name: str) -> Callable[[], None]:
        """Create a callback that records each invocation by action name."""
        def request() -> None:
            """Record the exact requested header action."""
            self.requests.append(name)
        return request

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Header controls and signal routing                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_clipped_conversation_title_consumes_tooltip_event(self) -> None:
        """Show the full contact name when the header cannot fit it."""
        self.window.render_selected_contact(replace(self.alice, nick='Alice & Bob <friends>'))
        title = self.window.conversation_title
        title.setFixedWidth(40)
        QCoreApplication.processEvents()

        event = QHelpEvent(QEvent.Type.ToolTip, QPoint(1, 2), QPoint(11, 12))
        event.ignore()
        with patch('src.gui.common.widgets.chrome.QToolTip.showText') as show:
            self.assertTrue(QCoreApplication.sendEvent(title, event))
        show.assert_called_once_with(QPoint(11, 12), '<qt><pre>Alice &amp; Bob &lt;friends&gt;</pre></qt>', title)
        self.assertTrue(event.isAccepted())
        self.assertEqual(title.text(), 'Alice & Bob <friends>')

    def test_each_header_control_requests_only_its_own_action_once(self) -> None:
        """Drive real controls independently, including hidden workflow actions when their owner enables them."""
        bindings = (
            ('conversation_title', 'open_contact_details'),
            ('psk_disclaimer_go_back_button', 'go_back_from_psk_disclaimer'),
            ('psk_disclaimer_proceed_button', 'proceed_from_psk_disclaimer'),
            ('add_contact_cancel_button', 'cancel_add_contact'),
            ('add_contact_ok_button', 'submit_add_contact'),
            ('group_cancel_button', 'cancel_group_form'),
            ('group_submit_button', 'submit_group_form'),
            ('add_contact_help_button', 'open_add_contact_help'),
            ('key_exchange_ok_button', 'accept_key_exchange_public_key'),
            ('key_exchange_help_button', 'open_key_exchange_help'),
            ('return_button', 'return_from_special_window'),
            ('verification_button', 'activate_key_header_button'),
            ('traffic_masking_button', 'toggle_traffic_masking'),
        )
        callbacks = {name: self.record_request(name) for _, name in bindings}
        header = ConversationHeader('#cc6699', **callbacks)
        header.resize(1800, 160)
        header.show()
        self.app.processEvents()
        self.assertEqual(self.requests, [])
        controls = (header.conversation_title, header.psk_disclaimer_go_back_button,
                    header.psk_disclaimer_proceed_button, header.add_contact_cancel_button,
                    header.add_contact_ok_button, header.group_cancel_button, header.group_submit_button,
                    header.add_contact_help_button, header.key_exchange_ok_button, header.key_exchange_help_button,
                    header.return_button, header.verification_button, header.traffic_masking_button)
        for control, (_, name) in zip(controls, bindings):
            with self.subTest(action=name):
                if control is not header.conversation_title:
                    self.assertEqual(control.isHidden(), control is not header.verification_button)
                control.show()
                control.setEnabled(True)
                self.app.processEvents()
                QTest.mouseClick(control, Qt.MouseButton.LeftButton)
                self.assertEqual(self.requests, [name])
                self.requests.clear()
                if control is not header.conversation_title:
                    control.hide()
        self.assertEqual(header.conversation_title.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(header.conversation_meta.textFormat(), Qt.TextFormat.PlainText)
        header.close()
        header.deleteLater()

    def test_conversation_menu_opens_and_routes_search_and_history(self) -> None:
        """Open the header menu and deliver each enabled action once."""
        self.window.render_selected_contact(self.alice)
        header = self.window.conversation_pane.header
        search = Mock()
        history = Mock()
        header.search_requested.connect(search)
        header.load_history_requested.connect(history)
        header.conversation_menu_button.click()
        self.assertTrue(header.conversation_menu.isVisible())
        header.search_button.click()
        search.assert_called_once_with()
        history.assert_not_called()
        header.load_history_button.setEnabled(True)
        header.conversation_menu_button.click()
        header.load_history_button.click()
        history.assert_called_once_with()
        self.assertFalse(header.conversation_menu.isVisible())

    def test_contact_and_group_headers_bind_metadata_to_the_same_snapshot(self) -> None:
        """Switch from Alice to Bob to a group without retaining the previous identity or metadata."""
        title = self.window.conversation_title
        meta = self.window.conversation_pane.conversation_meta
        for contact in (self.alice, replace(self.bob, nick='<b>Bob</b>')):
            with self.subTest(address=contact.address):
                self.window.render_selected_contact(contact)
                self.assertEqual(title.text(), contact.nick)
                self.assertEqual(title.toolTip(), 'Contact settings')
                self.assertEqual(title.cursor().shape(), Qt.CursorShape.PointingHandCursor)
                self.assertEqual(meta.text(), self.window.truncated_address(contact))
                self.assertTrue(meta.isVisible())
        group = GroupDisplay('<b>Group</b>', GroupID(b'abcd').hr_value, (self.bob.address,), True, False)
        self.window.render_selected_group(group)
        self.assertEqual(title.text(), group.name)
        self.assertEqual(title.toolTip(), 'Group details')
        self.assertEqual(meta.text(), group.group_id)
        self.assertTrue(self.window.verification_button.isHidden())
        header = self.window.conversation_pane.header
        header.show_scheduled_messages(group.name)
        self.assertEqual(header.scheduled_title.text(), f'Scheduled messages - {group.name}')
        self.assertEqual(header.scheduled_title.textFormat(), Qt.TextFormat.PlainText)
        self.assertTrue(header.scheduled_back_button.isVisible())
        self.assertTrue(title.isHidden())
        header.show_scheduled_messages(None)
        self.assertTrue(title.isVisible())
        self.assertTrue(header.scheduled_back_button.isHidden())
        self.window._display_settings = replace(self.window.display_settings,
                                                show_truncated_address_in=SecondaryIdentifierVisibility.HIDDEN,
                                                show_group_id_in=SecondaryIdentifierVisibility.HIDDEN)
        self.window.render_selected_contact(self.alice)
        self.assertEqual(meta.text(), '')
        self.assertTrue(meta.isHidden())
        self.window.render_selected_group(group)
        self.assertEqual(meta.text(), '')
        self.assertTrue(meta.isHidden())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Embedded workflow presentation                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_pending_key_header_uses_bobs_identity_and_configured_suffix_visibility(self) -> None:
        """Key setup displays the supplied recipient rather than the previously selected contact."""
        self.window.render_selected_contact(self.alice)
        self.window.render_key_exchange_header(self.bob)
        suffix = self.window.truncated_address(self.bob)
        self.assertEqual(self.window.conversation_title.text(), f'Key Exchange with Bob ({suffix})')
        self.assertTrue(self.window.conversation_pane.conversation_meta.isHidden())
        self.assertTrue(self.window.verification_button.isHidden())
        self.window._display_settings = replace(self.window.display_settings,
                                                show_truncated_address_in=SecondaryIdentifierVisibility.HIDDEN)
        self.window.render_key_exchange_header(self.bob)
        self.assertEqual(self.window.conversation_title.text(), 'Key Exchange with Bob')

    def test_draft_headers_clean_input_and_preserve_backend_snapshots(self) -> None:
        """Render each workflow header using the draft placeholder and active screen."""
        self.window.show_add_contact_placeholder('  Bob draft  ', self.bob.address.upper())
        self.window._add_contact_dialog = AddContactDialog(self.window)
        self.window.render_add_contact_header()
        self.assertEqual(self.window.conversation_title.text(), 'Add Contact Address')
        self.assertEqual(self.window.conversation_pane.conversation_meta.text(), 'Bob draft')
        self.assertEqual(self.window.conversation_pane.add_contact_cancel_button.text(), 'Go Back')
        self.window.show_add_contact_placeholder(ADD_CONTACT_PLACEHOLDER_TITLE, self.bob.address)
        self.window.render_add_contact_header()
        self.assertEqual(self.window.conversation_pane.conversation_meta.text(), self.bob.address[:FieldLength.ONION_ADDRESS_TRUNC])
        self.window._add_contact_dialog = None
        self.window._profile_selection_dialog = SelectProfileDialog(self.window, [])
        self.window.render_add_contact_header()
        self.assertEqual(self.window.conversation_title.text(), 'Select Profile For New Contact')
        self.assertTrue(self.window.conversation_pane.conversation_meta.isHidden())
        self.assertEqual(self.window.conversation_pane.add_contact_cancel_button.text(), 'Cancel')
        self.window._profile_selection_dialog = None
        self.window._key_exchange_dialog = PSKDisclaimerDialog(self.window)
        self.window.show_add_contact_placeholder(' Bob draft ', self.bob.address.upper())
        self.window.render_add_contact_header()
        prefix = self.bob.address[:FieldLength.ONION_ADDRESS_TRUNC]
        self.assertEqual(self.window.conversation_title.text(), f'Create PSK for Bob draft ({prefix})')
        self.window.show_add_contact_placeholder('', self.bob.address)
        self.window.render_add_contact_header()
        self.assertEqual(self.window.conversation_title.text(), f'Create PSK for {prefix} ({prefix})')

    def test_group_form_header_uses_its_own_title_and_description(self) -> None:
        """A group form owns the header only while the actual form exists."""
        self.window.render_group_form_header()
        form = CreateGroupDialog(self.window, cast(TransmitterBackend, self.backend))
        self.window._group_dialog = form
        self.window.render_group_form_header()
        self.assertEqual(self.window.conversation_title.text(), form.windowTitle())
        self.assertEqual(self.window.conversation_pane.conversation_meta.text(), form.header_description)
        self.assertEqual(self.window.conversation_title.toolTip(), '')
        self.assertEqual(self.window.conversation_title.cursor().shape(), Qt.CursorShape.ArrowCursor)
        self.assertTrue(self.window.verification_button.isHidden())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Backend-confirmed key action state                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_verification_button_distinguishes_missing_keys_pending_psk_and_confirmed_trust(self) -> None:
        """Never infer key readiness or trust from visible nicknames or an existing button label."""
        button = self.window.verification_button
        self.window.update_verification_button(replace(self.alice, fingerprints_visible=False, uses_psk=False))
        self.assertTrue(button.isHidden())
        self.assertFalse(button.isEnabled())
        self.assertEqual(button.toolTip(), 'No key verification level')
        self.assertEqual(button.text(), '')
        pending = replace(self.bob, uses_psk=True, psk_available=False)
        self.window.update_verification_button(pending)
        self.assertTrue(button.isVisible())
        self.assertTrue(button.isEnabled())
        self.assertEqual(button.text(), 'Start Contact PSK Import')
        self.assertEqual(button.property('role'), 'neutralAction')
        self.assertEqual(button.toolTip(), 'Start contact PSK import on Receiver')
        established = contact_display_from_contact(create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU))
        self.window.update_verification_button(established)
        self.assertEqual(button.text(), str(int(established.trust_level)))
        self.assertEqual(button.toolTip(), f'Key trust level {int(established.trust_level)}: {established.trust_label}')
        self.assertEqual(button.property('role'), 'icon')
        with patch.object(ScheduledMessagesUI, 'is_view_open', new_callable=PropertyMock, return_value=True):
            self.window.update_verification_button(established)
            self.assertTrue(button.isHidden())
            self.assertFalse(button.isEnabled())

        self.window.update_verification_button(established)
        self.assertTrue(button.isVisible())
        self.window.hide_verification_button()
        self.assertTrue(button.isHidden())
        self.assertFalse(button.isEnabled())

    def test_key_activation_uses_selected_contact_and_never_special_windows_or_groups(self) -> None:
        """Route Bob's pending import separately from established Alice verification."""
        with patch.object(KeyVerificationMixin, 'start_contact_psk_import_from_header') as start_import, \
                patch.object(KeyVerificationMixin, 'open_key_verification') as verify:
            for address in (None, SYSTEM_LOG_ACCOUNT, ADD_CONTACT_PLACEHOLDER_ACCOUNT,
                            self.window.group_selector(GroupID(b'abcd').hr_value), self.bob.address):
                with self.subTest(address=address):
                    self.contacts.pop(self.bob.address, None)
                    self.window.set_selected_recipient(address)
                    self.window.activate_key_header_button()
                    start_import.assert_not_called()
                    verify.assert_not_called()
            self.contacts[self.bob.address] = replace(self.bob, uses_psk=True, psk_available=False)
            self.window.set_selected_recipient(self.bob.address)
            self.window.activate_key_header_button()
            start_import.assert_called_once_with()
            verify.assert_not_called()
            self.window.set_selected_recipient(self.alice.address)
            self.window.activate_key_header_button()
            verify.assert_called_once_with()
            self.assertEqual(start_import.call_count, 1)


if __name__ == '__main__':
    unittest.main()
