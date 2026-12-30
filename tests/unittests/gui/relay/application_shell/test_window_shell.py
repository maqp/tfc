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
from datetime import datetime
from multiprocessing.queues import Queue
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, QRect, Qt
from PySide6.QtGui import QGuiApplication, QIcon
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QTabWidget, QVBoxLayout, QWidget

from src.backend.relay.entities import (
    RelayCircuitHop,
    RelayContactCircuits,
    RelayContactRequest,
    RelayContactUpdate,
    RelayDeletedPublicKey,
    RelayFingerprintExport,
    RelayGroupDeletion,
    RelayGroupEvent,
    RelayLogEvent,
    RelayMigrationRequest,
    RelayMigrationResponse,
    RelayOnionCircuit,
    RelayPartialPublicKey,
    RelayPartialTFCAddress,
    RelayProfile,
    RelayPublicKey,
)
from src.backend.relay.gui_events import (
    ONION_SERVICES_RUNNING,
    queue_relay_gui_profile_status,
    queue_relay_gui_setup_completed,
    queue_relay_gui_tor_status,
)
from src.backend.relay.relay_program import RelayProgram
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.group_id import GroupID
from src.common.exceptions import CheckInputError, ValidationError
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsRelay
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent
from src.common.queues import RelayQueue
from src.common.statics import CryptoVarLength, DatagramHeader, ProgramID, PublicKeyEncoding, QueueSignal
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolTestRun
from src.common.utils.encoding import encode_bound_public_key
from src.database.db_settings_relay import RelaySettings
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.gui.common.accent_settings import load_cached_accent_color, save_cached_accent_color
from src.gui.common.packet_tracking.table import PacketTrackingTable
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.dialogs import AboutPopover
from src.gui.relay.application_shell.window_shell import RelayMainWindow, run_relay_program
from src.gui.relay.main_window.address_panel import RelayProfileTabBar
from src.gui.relay.main_window.tabs.onion_circuits_tab import MaskedAddressWidget
from src.gui.relay.main_window.onion_service_status import OnionServiceStatusDialog
from src.gui.relay.main_window.tabs.contact_requests_tab import EXISTING_CONTACT_NOTICE
from src.gui.relay.main_window.tabs.fingerprints_tab import fingerprint_export_key, ordered_fingerprint_entries
from tests.factories import create_contact, nick_to_profile_pub_key


class TestRelayWindowShell(unittest.TestCase):
    """Protect profile-owned Relay presentation through real pages, cards, menus and dialogs."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for the real Relay shell and deferred widget cleanup."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build two distinct local profiles sharing one remote account without worker or disk I/O."""
        self.directory = TemporaryDirectory()
        self.cache = Path(self.directory.name) / 'relay.json'
        save_cached_accent_color(self.cache, '#cc6699')
        boundary = patch('src.gui.relay.application_shell.window_shell.RELAY_GUI_SETTINGS_PATH', self.cache)
        boundary.start()
        self.addCleanup(boundary.stop)
        history = patch('src.gui.common.packet_tracking.page.load_persisted_packet_tracking_rows', return_value=[])
        self.history = history.start()
        self.addCleanup(history.stop)
        self.arguments = LaunchArgumentsRelay(BoolLocalTest(True), BoolDataDiodeSockets(False),
                                              BoolQubes(False), BoolTestRun(True))
        self.window = RelayMainWindow(self.arguments)
        self.window.show()
        self.app.processEvents()
        self.owner, self.other = 'a' * 56, 'b' * 56
        self.remote, self.sender = create_contact().onion_address, create_contact('Bob').onion_address
        self.timestamp = datetime(2026, 1, 2, 12, 34, 56)
        self.backend = Mock(spec=RelayProgram)
        self.backend.gateway = Mock(spec=Gateway)
        self.backend.gateway.settings = Mock(program_id=ProgramID.RP, local_testing_mode=True,
                                             qubes=False, serial_error_correction=5, settings_reset_warning='')
        self.backend.relay_settings = Mock(spec=RelaySettings, require_resends=True)
        self.backend.profiles = (RelayProfile(self.owner, '', True), RelayProfile(self.other, '', False))
        self.backend.active_profile_address = self.owner
        self.backend.address = self.owner
        self.backend.buffer_key = None
        self.backend.contact_circuits = {}
        self.backend.tor_status = 'Waiting for Tor'
        self.backend.confirmation_code = ''
        self.backend.select_profile.side_effect = self.select_profile
        self.backend.relay_setting_lines.return_value = [('Require resends', 'On')]
        for name in ('drain_accent_colors', 'drain_tor_status', 'drain_log_events', 'drain_process_failures',
                     'drain_buffer_key', 'drain_contact_updates', 'drain_contact_requests', 'drain_migration_requests',
                     'drain_migration_responses',
                     'drain_migration_request_closures',
                     'drain_migration_response_closures',
                     'drain_partial_tfc_addresses', 'drain_partial_address_changes', 'drain_public_keys', 'drain_deleted_public_keys',
                     'drain_partial_public_keys', 'drain_fingerprints', 'drain_group_events',
                     'drain_group_refresh_events', 'drain_packet_tracking_events'):
            getattr(self.backend, name).return_value = []
        for name in ('drain_profiles', 'drain_profile_statuses', 'drain_onion_circuits', 'drain_address',
                     'drain_relay_setup_completed', 'drain_confirmation_code_consumed',
                     'drain_packet_tracking_history_clear'):
            getattr(self.backend, name).return_value = False
        self.clipboard = self.app.clipboard().text()

    def tearDown(self) -> None:
        """Retire polling and all owned Qt callbacks without stopping a real Relay backend."""
        self.window.stop_runtime_timers()
        self.window._backend = None
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.clipboard().setText(self.clipboard)
        self.directory.cleanup()

    def attach(self) -> None:
        """Publish explicit backend snapshots without starting workers or native polling."""
        self.window._backend = self.backend
        self.window._sync_profile_tabs()
        self.window._update_address()

    def select_profile(self, address: str) -> bool:
        """Model Source-confirmed profile switching independently of tab position."""
        profiles = cast(tuple[RelayProfile, ...], cast(object, self.backend.profiles))
        if address not in {row.address for row in profiles}:
            return False
        self.backend.active_profile_address = address
        self.backend.address = address
        return True

    def request(self, *, owner: str = '', address: str = '', source: str = '') -> RelayContactRequest:
        """Create an explicitly owned request with a stable receive timestamp."""
        return RelayContactRequest(self.timestamp, address or self.remote, source, owner or self.owner)

    def key(self, owner: str, value: bytes = b'K' * 64) -> RelayPublicKey:
        """Encode key material against the ordered remote/local identity pair."""
        encoded = encode_bound_public_key(value, bytes(PublicKeyEncoding.BASE58), self.remote, owner)
        return RelayPublicKey(self.timestamp, self.remote, encoded, 'Compare on Transmitter', owner)

    def confirm(self, handle: AnchoredPopoverHandle) -> None:
        """Click the destructive control on an actual modeless deletion confirmation."""
        popover = handle.popover
        self.assertIsNotNone(popover)
        buttons = cast(QDialog, popover).findChildren(ActionButton)
        next(button for button in buttons if button.text() == 'Delete').click()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_graph_uses_cached_accent_global_views_and_separate_profile_workspace(self) -> None:
        """The shell composes one owned page graph without starting Relay processes."""
        window = self.window
        self.assertEqual(window._accent_color, '#cc6699')
        self.assertEqual(window.windowTitle(), 'TFC - Relay')
        self.assertIs(window.launch_arguments, self.arguments)
        self.assertIsNone(window.backend)
        self.assertFalse(window.backend_starting)
        self.assertFalse(window._poll_timer.isActive())
        self.assertFalse(window._packet_warning_blink_timer.isActive())
        self.assertEqual(window._central_stack.count(), 3)
        self.assertEqual([window._tabs.tabText(i) for i in range(5)],
                         ['Onion Circuits', 'Contact Requests', 'Public Keys', 'Groups', 'Migration Requests'])
        self.assertIs(window._workspace_stack.widget(0), window._log)
        self.assertIs(window._workspace_stack.widget(1), window._fingerprints_page)
        self.assertIs(window._workspace_stack.widget(2), window._profile_workspace)
        self.assertTrue(window._profile_workspace.isAncestorOf(window._address_panel))
        self.assertTrue(window._profile_workspace.isAncestorOf(window._tabs))
        self.assertFalse(window._profile_tabs.drawBase())
        self.assertEqual(window._workspace_content_panel.objectName(), 'relayWorkspaceContentPanel')
        self.assertEqual(cast(QVBoxLayout, window._workspace_content_panel.layout()).contentsMargins().left(), 14)
        placeholder = window._contact_request_placeholder
        self.assertEqual(placeholder.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertIs(placeholder.parentWidget(), window._contact_request_container)
        self.assertEqual(window._contact_request_layout.stretch(window._contact_request_layout.indexOf(placeholder)), 1)
        self.assertEqual(window._contact_request_layout.stretch(window._contact_request_layout.count() - 1), 0)
        self.assertTrue(window._contact_request_helper.isHidden())

        screen = Mock()
        screen.availableGeometry.return_value = QRect(1920, 0, 1920, 1040)
        screen.geometry.return_value = QRect(1920, 0, 1920, 1080)
        arguments = replace(self.arguments, qubes=BoolQubes(True))
        with patch.object(QGuiApplication, 'screenAt', return_value=screen):
            window = RelayMainWindow(arguments)
        try:
            window.show()
            self.app.processEvents()
            self.assertEqual(window.size().toTuple(), (838, 1023))
            window.resize(800, 450)
            self.app.processEvents()
            self.assertEqual(window.size().toTuple(), (800, 450))
        finally:
            window.close()
            window.deleteLater()

    def test_missing_logo_does_not_prevent_construction_of_the_relay_workspace(self) -> None:
        """The optional icon is independent of account pages and backend startup."""
        with patch('src.gui.relay.application_shell.window_shell.application_icon', return_value=QIcon()):
            window = RelayMainWindow(self.arguments)
        self.addCleanup(window.deleteLater)
        self.addCleanup(window.close)
        self.assertTrue(window.windowIcon().isNull())
        self.assertEqual(window.windowTitle(), 'TFC - Relay')
        self.assertIs(window._tabs.widget(0), window._circuit_page)
        self.assertFalse(window.backend_starting)

    def test_profile_events_before_tab_publication_retain_their_explicit_owner(self) -> None:
        """Early owned unread events survive until the backend's profile tabs become available."""
        self.window._bump_profile_unread(self.owner, self.window.TAB_GROUPS)
        self.assertEqual(self.window._unread_by_profile[self.owner][self.window.TAB_GROUPS], 1)
        self.assertEqual(self.window._profile_tabs.profile_index(self.owner), -1)
        self.window._backend = self.backend
        self.window._activate_scoped_tab(self.window.TAB_CONTACT_REQUESTS)
        self.assertIs(self.window._workspace_stack.currentWidget(), self.window._profile_workspace)
        self.assertEqual(self.backend.active_profile_address, self.owner)
        self.window._sync_profile_tabs()
        self.assertIn('(1)', self.window._profile_tabs.tabText(self.window._profile_tabs.profile_index(self.owner)))

    def test_latest_accent_is_persisted_and_updates_live_cards_status_and_about(self) -> None:
        """Replicated accent updates reach every owned page and live detached overlay."""
        self.attach()
        self.window.apply_accent_colors(['#112233'])
        self.assertIsNone(self.window._onion_status_dialog)
        self.assertIsNone(self.window._about_popover)
        self.assertEqual(load_cached_accent_color(self.cache), '#112233')
        self.window._append_contact_requests([self.request()])
        self.window._open_onion_status_dialog()
        self.window._open_about()
        self.window.apply_accent_colors([])
        self.window.apply_accent_colors(['#112233', '#DDEEFF'])
        self.assertEqual(load_cached_accent_color(self.cache), '#ddeeff')
        self.assertEqual(self.window._accent_color, '#ddeeff')
        self.assertIn('#ddeeff', self.window.styleSheet())
        card = self.window._contact_request_cards_by_address[(self.owner, self.remote)]
        self.assertEqual(card._accent_color, '#ddeeff')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_navigation_keeps_global_views_and_clears_only_the_current_owned_counter(self) -> None:
        """Global unread counts never inflate a profile's badge or clear another profile's count."""
        self.attach()
        self.window._unread_by_profile[self.owner] = {self.window.TAB_CONTACT_REQUESTS: 2,
                                                      self.window.TAB_PUBLIC_KEYS: 3,
                                                      self.window.TAB_GROUPS: 4,
                                                      self.window.TAB_LOG: 99,
                                                      self.window.TAB_FINGERPRINTS: 99}
        self.window._unread_by_profile[self.other] = {self.window.TAB_GROUPS: 8}
        self.window._sync_profile_tabs()
        index = self.window._profile_tabs.profile_index(self.owner)
        self.assertEqual(self.window._profile_tabs.tabText(index), 'U:aaaaa (9)')
        self.window._profile_tabs.setCurrentIndex(index)
        self.assertIs(self.window._workspace_stack.currentWidget(), self.window._profile_workspace)
        self.assertNotIn(self.window.TAB_CONTACT_REQUESTS, self.window._unread_by_profile[self.owner])
        self.window._activate_scoped_tab(self.window.TAB_GROUPS)

        self.assertNotIn(self.window.TAB_GROUPS, self.window._unread_by_profile[self.owner])
        self.assertEqual(self.window._unread_by_profile[self.other][self.window.TAB_GROUPS], 8)
        self.window._bump_profile_unread(self.owner, self.window.TAB_GROUPS)
        self.assertNotIn(self.window.TAB_GROUPS, self.window._unread_by_profile[self.owner])
        self.window._bump_profile_unread(self.other, self.window.TAB_GROUPS)
        self.assertEqual(self.window._unread_by_profile[self.other][self.window.TAB_GROUPS], 9)
        self.window._bump_profile_unread('', self.window.TAB_PUBLIC_KEYS)
        self.assertEqual(self.window._unread_by_tab[self.window.TAB_PUBLIC_KEYS], 1)
        self.window._activate_scoped_tab(self.window.TAB_PUBLIC_KEYS)
        self.assertEqual(self.window._unread_by_tab[self.window.TAB_PUBLIC_KEYS], 0)
        self.window._select_profile_tab(-1)
        self.window._tab_changed(-1)
        self.window._profile_tabs.setCurrentIndex(RelayProfileTabBar.LOG_INDEX)
        self.window._append_log_events([RelayLogEvent(self.timestamp, 'Visible log')])
        self.assertEqual(self.window._unread_by_tab[self.window.TAB_LOG], 0)
        self.window._backend = None
        self.window._select_profile_tab(index)
        self.window._sync_profile_tabs()
        self.window._update_address()
        self.window._activate_scoped_tab(self.window.TAB_GROUPS)

    def test_rejected_profile_selection_preserves_current_workspace_and_identity(self) -> None:
        """A backend-rejected profile switch cannot repaint the account panel for the requested profile."""
        self.attach()
        self.window._activate_scoped_tab(self.window.TAB_CONTACT_REQUESTS)
        current = self.window._workspace_stack.currentWidget()
        self.backend.select_profile.reset_mock()
        self.backend.select_profile.side_effect = None
        self.backend.select_profile.return_value = False
        self.window._profile_tabs.setCurrentIndex(self.window._profile_tabs.profile_index(self.other))
        self.backend.select_profile.assert_called_once_with(self.other)
        self.assertEqual(self.backend.active_profile_address, self.owner)
        self.assertIs(self.window._workspace_stack.currentWidget(), current)

    def test_received_requests_keep_same_remote_addresses_separate_and_feedback_profile_bound(self) -> None:
        """Selecting or typing against one local profile cannot mark another profile's request."""
        self.attach()
        self.window._activate_scoped_tab(self.window.TAB_CONTACT_REQUESTS)
        self.window._append_contact_requests([self.request(), self.request(owner=self.other)])
        first, second = (self.owner, self.remote), (self.other, self.remote)
        cards = self.window._contact_request_cards_by_address
        self.assertEqual(len(cards), 2)
        self.assertFalse(cards[first].isHidden())
        self.assertTrue(cards[second].isHidden())
        cards[first].clicked.emit()
        self.window._append_partial_tfc_addresses([RelayPartialTFCAddress(self.timestamp, 'CCCC', self.owner),
                                                  RelayPartialTFCAddress(self.timestamp, 'wrong', self.other)])
        self.assertEqual(self.window._selected_contact_request_address, first)
        self.assertEqual(self.window._partial_tfc_address_by_profile, {self.owner: 'cccc', self.other: 'wrong'})
        self.window._append_contact_requests([self.request()])
        self.assertEqual(len(cards), 2)
        self.backend.active_profile_address = self.other
        self.window._filter_contact_requests_by_profile()
        self.assertIsNone(self.window._selected_contact_request_address)
        self.assertTrue(cards[first].isHidden())
        self.assertFalse(cards[second].isHidden())
        self.window._select_contact_request(second)
        self.assertEqual(self.window._selected_contact_request_address, second)
        self.window._select_contact_request(first)
        self.assertFalse(cards[second].property('selected'))
        self.window._contact_request_container.background_clicked.emit()
        self.assertIsNone(self.window._selected_contact_request_address)
        self.window._select_contact_request((self.owner, self.sender))
        self.assertIsNone(self.window._selected_contact_request_address)
        self.assertFalse(self.window._upsert_contact_request('short', profile_address=self.owner))

    def test_known_shared_requests_remain_nonselectable_and_whois_uses_the_captured_profile(self) -> None:
        """Shared known identities expose sender/recipient lookup while ordinary known requests are dismissed."""
        self.attach()
        self.window._known_contact_addresses.update({(self.owner, self.remote), (self.owner, self.sender)})
        self.window._append_contact_requests([self.request(source=self.sender), self.request(address=self.sender)])
        card = self.window._contact_request_cards_by_address[(self.owner, self.remote)]
        self.assertTrue(card.is_existing_contact_notice)
        self.assertEqual(card.toolTip(), '')
        self.assertEqual(''.join(label.text() for label in card._chunk_labels), self.remote)
        notice = cast(QWidget, card.findChild(QWidget, 'contactRequestExistingNotice'))
        self.assertEqual(notice.accessibleName(), EXISTING_CONTACT_NOTICE.format(address=self.remote[:5]))
        self.assertIsNone(card.findChild(QLabel, 'contactRequestIdentityWarning'))
        cast(QPushButton, card.findChild(QPushButton, 'contactRequestWhoisButton')).click()
        cast(QPushButton, card.findChild(QPushButton, 'contactRequestExistingWhoisButton')).click()
        self.assertEqual(self.backend.request_group_member_whois.call_args_list,
                         [call(self.sender, self.owner), call(self.remote, self.owner)])
        self.window._select_contact_request((self.owner, self.remote))
        self.assertIsNone(self.window._selected_contact_request_address)
        self.backend.remove_cached_contact_request.assert_called_once_with(self.sender, self.owner)
        self.window._apply_contact_updates([RelayContactUpdate(QueueSignal.RP_ADD_CONTACT_HEADER, self.remote, self.owner)])
        self.assertIn((self.owner, self.remote), self.window._contact_request_cards_by_address)
        self.window._apply_contact_updates([RelayContactUpdate(QueueSignal.RP_REMOVE_CONTACT_HEADER, self.remote, self.owner)])
        self.assertNotIn((self.owner, self.remote), self.window._contact_request_cards_by_address)
        self.assertEqual(self.backend.remove_cached_contact_request.call_args_list,
                         [call(self.sender, self.owner), call(self.remote, self.owner)])

    def test_removing_an_unknown_contact_preserves_pending_requests_and_selection(self) -> None:
        """Keep incoming contact requests when the contact is absent or the header is unrelated."""
        self.attach()
        self.window._clear_contact_request_selection()
        self.window._append_contact_requests([self.request()])
        identity = (self.owner, self.remote)
        self.window._select_contact_request(identity)
        card = self.window._contact_request_cards_by_address[identity]
        self.window._apply_contact_updates([
            RelayContactUpdate(QueueSignal.RP_REMOVE_CONTACT_HEADER, self.remote, self.owner),
            RelayContactUpdate(QueueSignal.RP_REMOVE_CONTACT_HEADER, self.sender, self.owner),
            RelayContactUpdate(QueueSignal.RP_PROMOTE_CONTACT_HEADER, self.remote, self.owner),
        ])
        self.assertIs(self.window._contact_request_cards_by_address[identity], card)
        self.assertEqual(self.window._selected_contact_request_address, identity)
        self.assertNotIn(identity, self.window._known_contact_addresses)
        self.backend.remove_cached_contact_request.assert_not_called()

    def test_received_deletion_toggles_replaces_manual_confirmation_and_preserves_captured_identity(self) -> None:
        """Native confirmation cannot redirect a received request deletion after profile selection changes."""
        self.attach()
        self.window._activate_scoped_tab(self.window.TAB_CONTACT_REQUESTS)
        self.window._append_contact_requests([self.request(), self.request(address=self.sender)])
        first, second = (self.owner, self.remote), (self.owner, self.sender)
        cards = self.window._contact_request_cards_by_address
        cards[first].delete_button.click()
        self.assertTrue(self.window._contact_request_delete_handle.is_open())
        cards[first].delete_button.click()
        self.assertFalse(self.window._contact_request_delete_handle.is_open())
        cards[first].delete_button.click()
        cards[second].delete_button.click()
        self.assertEqual(self.window._contact_request_delete_address, second)
        self.window.resize(1050, 680)
        self.app.processEvents()
        self.window._contact_request_scroll_moved(1)
        self.confirm(self.window._contact_request_delete_handle)
        self.backend.remove_cached_contact_request.assert_called_once_with(self.sender, self.owner)
        self.assertIn(first, cards)
        self.window._request_delete_contact_request(second)
        with patch('src.gui.relay.application_shell.window_shell.shift_is_held', return_value=True):
            cards[first].delete_button.click()
        self.assertEqual(cards, {})
        self.window._delete_contact_request(first)
        self.window._backend = None
        self.window._remove_contact_request_from_cache(first)

    def test_manual_entry_reuses_empty_focus_and_validates_known_or_duplicate_addresses(self) -> None:
        """Inline account readiness keeps errors in the actual card and replaces only a valid new entry."""
        self.attach()
        self.window._activate_scoped_tab(self.window.TAB_CONTACT_REQUESTS)
        self.window._add_contact_request_button.click()
        self.app.processEvents()
        first = self.window._manual_contact_request_cards[0]
        self.assertTrue(first._address_input.hasFocus())
        self.window._add_contact_request_button.click()
        self.app.processEvents()
        self.assertEqual(self.window._manual_contact_request_cards, [first])
        first._address_input.setText('b')
        self.window._add_contact_request_button.click()
        self.app.processEvents()
        empty = self.window._manual_contact_request_cards[1]
        empty.delete_button.click()
        self.assertEqual(self.window._manual_contact_request_cards, [first])
        self.window._known_contact_addresses.add((self.owner, self.remote))
        first._address_input.setText(self.remote)
        self.assertIn('already in your Relay contact list', first._status.text())
        self.window._known_contact_addresses.clear()
        self.window._upsert_contact_request(self.remote, profile_address=self.owner)
        first._address_input.setText('c')
        first._address_input.setText(self.remote)
        self.assertIn('already in Contact Requests', first._status.text())
        first._address_input.setText(self.sender)
        self.assertEqual(self.window._manual_contact_request_cards, [])
        self.assertEqual(self.window._selected_contact_request_address, (self.owner, self.sender))
        self.window._focus_manual_contact_request_card(first)
        self.window._remove_manual_contact_request_card(first)

    def test_manual_delete_toggle_mutually_excludes_received_confirmations(self) -> None:
        """Deleting partial entries asks once, and only the current captured card is removed."""
        self.attach()
        self.window._activate_scoped_tab(self.window.TAB_CONTACT_REQUESTS)
        self.window._add_manual_contact_request()
        first = self.window._manual_contact_request_cards[0]
        first._address_input.setText('b')
        first.delete_button.click()
        self.assertTrue(self.window._manual_delete_handle.is_open())
        first.delete_button.click()
        self.assertFalse(self.window._manual_delete_handle.is_open())
        self.window._add_manual_contact_request()
        second = self.window._manual_contact_request_cards[1]
        second._address_input.setText('c')
        first.delete_button.click()
        second.delete_button.click()
        self.assertIs(self.window._manual_delete_card, second)
        self.window._position_manual_delete_popover()
        self.window._append_contact_requests([self.request()])
        received = self.window._contact_request_cards_by_address[(self.owner, self.remote)]
        received.delete_button.click()
        self.assertFalse(self.window._manual_delete_handle.is_open())
        first.delete_button.click()
        self.assertFalse(self.window._contact_request_delete_handle.is_open())
        self.confirm(self.window._manual_delete_handle)
        self.assertEqual(self.window._manual_contact_request_cards, [second])
        with patch('src.gui.relay.application_shell.window_shell.shift_is_held', return_value=True):
            second.delete_button.click()
        self.assertEqual(self.window._manual_contact_request_cards, [])

    def test_public_key_copy_button_follows_isolation_mode_and_override(self) -> None:
        """Apply the launch configuration when creating a received public-key card."""
        key = self.key(self.owner)
        for local_test, qubes, override, show_copy in ((False, False, False, False),
                                                       (False, True,  False, True),
                                                       (True,  False, False, True),
                                                       (False, False, True,  True)):
            with self.subTest(local_test=local_test, qubes=qubes, override=override), \
                    patch('src.gui.relay.application_shell.window_shell.ENABLE_PUB_KEY_COPY_BUTTON_IN_HW_ISOLATED_MODE',
                          override):
                arguments = replace(self.arguments, local_test=BoolLocalTest(local_test),
                                    qubes=BoolQubes(qubes), test_run=BoolTestRun(False))
                window = RelayMainWindow(arguments)
                self.addCleanup(window.deleteLater)
                window._backend = self.backend
                window._sync_profile_tabs()
                window._append_public_keys([key], activate=True)
                page = window._public_key_tabs.currentWidget()
                copy_buttons = [button for button in page.findChildren(ActionButton) if button.text() == 'Copy']
                self.assertEqual(len(copy_buttons), int(show_copy))
                if copy_buttons:
                    self.assertTrue(copy_buttons[0].isVisibleTo(window))
                    self.app.clipboard().clear()
                    copy_buttons[0].click()
                    self.assertEqual(self.app.clipboard().text(), key.public_key)

    def test_public_keys_and_encoding_feedback_remain_separate_for_the_same_remote(self) -> None:
        """Displayed chunks and clipboard use the complete profile/contact binding, including encoding-only changes."""
        self.attach()
        self.window._append_partial_public_keys([RelayPartialPublicKey(self.timestamp, self.sender, '',
                                                                       bytes(PublicKeyEncoding.BASE32), self.owner)])
        self.assertEqual(self.window._partial_public_key_encoding_by_address[(self.owner, self.sender)],
                         bytes(PublicKeyEncoding.BASE32))
        self.assertNotIn((self.owner, self.sender), self.window._partial_public_key_by_address)
        self.assertNotIn((self.owner, self.sender), self.window._public_key_widgets_by_address)
        first, second = (self.owner, self.remote), (self.other, self.remote)
        raw_key       = b'K' * CryptoVarLength.HYBRID_PUBLIC_KEY
        key_a, key_b  = self.key(self.owner, raw_key), self.key(self.other, b'B' * CryptoVarLength.HYBRID_PUBLIC_KEY)
        self.window._append_public_keys([key_a, key_b])
        self.assertTrue(self.window._public_key_tabs.isTabVisible(self.window._public_key_tab_index(first)))
        self.assertFalse(self.window._public_key_tabs.isTabVisible(self.window._public_key_tab_index(second)))
        base32 = encode_bound_public_key(raw_key, bytes(PublicKeyEncoding.BASE32), self.remote, self.owner)
        self.window._append_partial_public_keys([RelayPartialPublicKey(self.timestamp, self.remote, '',
                                                                       bytes(PublicKeyEncoding.BASE32), self.owner)])
        labels = self.window._public_key_widgets_by_address[first][3]
        self.assertEqual(''.join(label.text() for label in labels), base32)
        self.assertEqual(self.window._public_key_by_address[second], key_b.public_key)
        scroll = self.window._public_key_scroll_by_address[first]
        with patch.object(scroll, 'ensureWidgetVisible', wraps=scroll.ensureWidgetVisible) as follow:
            self.window._append_partial_public_keys([RelayPartialPublicKey(self.timestamp, self.remote, base32[:28],
                                                                           bytes(PublicKeyEncoding.BASE32), self.owner)])
            self.app.processEvents()
            follow.assert_called_once_with(labels[3], 8, 12)
        self.window._append_public_keys([key_a], activate=True)
        self.app.processEvents()
        self.window._copy_public_key(first)
        self.assertEqual(self.app.clipboard().text(), base32)
        self.window._append_partial_public_keys([RelayPartialPublicKey(self.timestamp, self.remote, base32[:7],
                                                                       bytes(PublicKeyEncoding.BASE32), self.owner)])
        self.window._append_partial_public_keys([RelayPartialPublicKey(self.timestamp, self.remote, base32[:7],
                                                                       bytes(PublicKeyEncoding.BASE32), self.owner)])
        self.window._append_partial_public_keys([RelayPartialPublicKey(self.timestamp, self.remote, '',
                                                                       bytes(PublicKeyEncoding.BASE32), self.owner)])
        self.backend.active_profile_address = self.other
        self.window._filter_public_keys_by_profile()
        self.assertTrue(self.window._public_key_tabs.isTabVisible(self.window._public_key_tab_index(second)))
        self.assertFalse(self.window._public_key_tabs.isTabVisible(self.window._public_key_tab_index(first)))
        self.assertEqual(self.window._public_key_tabs.currentWidget().property('profileAddress'), self.other)
        self.window._delete_public_keys([RelayDeletedPublicKey(self.timestamp, self.remote, self.other)])
        self.assertNotIn(second, self.window._public_key_by_address)
        self.window._ensure_partial_public_key_chunk_visible(second, 0)
        self.window._copy_public_key(second)
        self.window._follow_partial_public_key_input(second, '', 'x')
        self.window._append_public_keys([RelayPublicKey(self.timestamp, self.remote, '', profile_address=self.owner)])
        self.assertEqual(self.window._public_key_widgets_by_address[first][3], [])
        self.window._follow_partial_public_key_input(first, '', 'x')
        self.window._ensure_partial_public_key_chunk_visible(first, 1)
        self.window._render_public_key_feedback(second)

    def test_profile_removal_including_empty_snapshot_prunes_cards_feedback_and_known_contacts(self) -> None:
        """A deleted local identity cannot retain widgets or resurrect partial feedback on later snapshots."""
        self.attach()
        self.window._append_contact_requests([self.request(), self.request(owner=self.other)])
        self.window._append_public_keys([self.key(self.owner), self.key(self.other)])
        self.window._append_partial_public_keys([RelayPartialPublicKey(self.timestamp, self.sender, 'abc',
                                                                       bytes(PublicKeyEncoding.BASE32), self.other)])
        self.window._append_partial_tfc_addresses([RelayPartialTFCAddress(self.timestamp, 'abc', self.other)])
        self.window._known_contact_addresses.add((self.other, self.sender))
        self.window._add_manual_contact_request()
        self.backend.profiles = ()
        self.backend.active_profile_address = ''
        self.window._sync_profile_tabs()
        self.window._sync_profile_filtered_views()
        self.assertEqual(self.window._contact_request_cards_by_address, {})
        self.assertEqual(self.window._manual_contact_request_cards, [])
        self.assertEqual(self.window._known_contact_addresses, set())
        self.assertEqual(self.window._partial_tfc_address_by_profile, {})
        self.assertEqual(self.window._public_key_widgets_by_address, {})
        self.assertEqual(self.window._partial_public_key_by_address, {})
        self.assertEqual(self.window._partial_public_key_encoding_by_address, {})
        self.assertTrue(self.window._public_key_tabs.isHidden())
        self.assertFalse(self.window._contact_request_placeholder.isHidden())
        self.window._backend = None
        self.window._sync_profile_filtered_views()

    def test_fingerprint_exports_replace_matching_cards_and_remove_the_global_selector_after_last_delete(self) -> None:
        """Account-free fingerprint pairs remain distinct and their own print/delete callbacks stay bound."""
        first = RelayFingerprintExport(self.timestamp, b'u' * 32, b'c' * 32)
        second = RelayFingerprintExport(self.timestamp, b'v' * 32, b'd' * 32)
        self.window._append_fingerprints([first, second])
        key_a, key_b = fingerprint_export_key(first), fingerprint_export_key(second)
        cards = self.window._fingerprint_cards_by_key
        original = cards[key_a]
        self.window._append_fingerprints([first])
        self.assertIs(cards[key_a], original)
        self.assertEqual(self.window._fingerprint_card_layout.count(), 2)
        self.assertEqual(self.window._fingerprints_page.findChildren(QTabWidget), [])
        self.window._profile_tabs.setCurrentIndex(RelayProfileTabBar.FINGERPRINTS_INDEX)
        self.assertIs(self.window._workspace_stack.currentWidget(), self.window._fingerprints_page)
        self.window._remove_fingerprint_export(key_a)
        self.assertIn(key_b, cards)
        self.assertTrue(self.window._profile_tabs.isTabVisible(RelayProfileTabBar.FINGERPRINTS_INDEX))
        self.window._remove_fingerprint_export(key_b)
        self.assertFalse(self.window._profile_tabs.isTabVisible(RelayProfileTabBar.FINGERPRINTS_INDEX))
        self.assertIs(self.window._workspace_stack.currentWidget(), self.window._log)
        self.assertEqual(self.window._unread_by_tab[self.window.TAB_FINGERPRINTS], 0)
        self.window._remove_fingerprint_export(key_b)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_runtime_starts_and_stops_timers_for_packet_tracking_and_close(self) -> None:
        """Started backends enable history and warnings; acknowledgment clears only existing blockers."""
        self.window.activate_backend(self.backend)
        self.assertEqual(self.history.call_args_list,
                         [call(ProgramID.RP, PacketDirection.RELAY_FROM_SOURCE, buffer_key=None),
                          call(ProgramID.RP, PacketDirection.RELAY_TO_DESTINATION, buffer_key=None)])
        self.assertTrue(self.window._poll_timer.isActive())
        tables = self.window._packet_tracking_page.findChildren(PacketTrackingTable)
        self.assertEqual([table.model().rowCount() for table in tables], [0, 0])
        self.assertFalse(self.window._packet_warning_active)
        packet = PacketTrackingEvent(PacketDirection.RELAY_FROM_SOURCE, PacketStatus.MISSED, self.timestamp, 42)
        self.backend.drain_packet_tracking_events.return_value = [packet]
        self.window.refresh_packet_tracking(self.backend)
        self.window._set_packet_warning_active(True)
        self.assertTrue(self.window._packet_warning_blink_timer.isActive())
        self.window._toggle_packet_warning_blink()
        self.assertFalse(self.window._packet_warning_blink_on)
        self.window._show_packet_tracking_page()
        self.assertIs(self.window._central_stack.currentWidget(), self.window._packet_tracking_page)
        self.assertFalse(self.window._packet_warning_active)
        self.window._toggle_packet_warning_blink()
        self.window._set_packet_warning_active(False)
        self.backend.drain_packet_tracking_history_clear.return_value = True
        self.window.refresh_packet_tracking(self.backend)
        self.window._close_packet_tracking_page()
        self.assertEqual(self.window._central_stack.currentIndex(), 0)
        self.window._backend = None
        self.window._refresh_packet_warning()
        self.window.close()
        self.assertFalse(self.window._poll_timer.isActive())
        self.assertFalse(self.window._packet_warning_blink_timer.isActive())

    def test_packet_details_and_about_show_security_notice_on_owned_surfaces(self) -> None:
        """Show Relay and gateway connection details alongside the local testing notice."""
        self.window._show_data_diode_page()
        self.window._open_about()
        first = self.window._about_popover
        self.window._open_about()
        self.assertIs(self.window._about_popover, first)
        self.window._toggle_about()
        self.attach()
        self.window._toggle_about()
        notices = [label.text() for label in cast(AboutPopover, self.window._about_popover).findChildren(QLabel)
                   if label.property('role') == 'aboutSecurityNotice']
        self.assertTrue(any('local testing' in text.lower() for text in notices))
        self.window._show_packet_tracking_page()
        self.backend.gateway.settings.local_test_output = None
        self.backend.gateway.settings.local_test_input = None
        self.backend.gateway.settings.local_test_interfaces = []
        self.backend.gateway.settings.serial_interfaces = []
        self.backend.gateway.settings.serial_baudrate = 19200
        self.window._packet_tracking_page.configure_diode_requested.emit()
        diode = self.window._data_diode_page
        self.assertIs(self.window._central_stack.currentWidget(), diode)
        text = ' '.join(label.text() for label in diode.findChildren(QLabel))
        self.assertIn('Require resends', text)
        self.assertIn('Local testing socket', text)
        self.window.resize(1150, 740)
        self.app.processEvents()
        self.assertTrue(diode.isVisible())
        diode.back_requested.emit()
        self.assertIs(self.window._central_stack.currentWidget(), self.window._packet_tracking_page)
        self.window._close_packet_tracking_page()
        self.assertFalse(diode.isVisible())

    def test_onion_status_progress_completion_consumption_and_reconnect_keep_address_refresh_passive(self) -> None:
        """Progress alone opens status, while plain account snapshots never display confirmation implicitly."""
        self.window._handle_onion_status_events([])
        self.window._present_relay_setup_confirmation()
        self.window._reconnect_onion_service()
        self.attach()
        self.window._update_address()
        self.assertIsNone(self.window._onion_status_dialog)
        self.backend.tor_status = 'Bootstrapped 42%: Loading network status'
        self.window._handle_onion_status_events([RelayLogEvent(self.timestamp, self.backend.tor_status)])
        dialog = self.window._onion_status_dialog
        self.assertIsNotNone(dialog)
        self.window._open_onion_status_dialog()
        self.assertIs(self.window._onion_status_dialog, dialog)
        self.window._reconnect_onion_service()
        self.backend.reconnect_onion_service.assert_called_once_with()
        self.backend.confirmation_code = 'ab'
        self.window._present_relay_setup_confirmation()
        self.assertEqual(cast(OnionServiceStatusDialog, self.window._onion_status_dialog)._confirmation_code.text(), 'ab')
        self.window._hide_confirmation_code()
        self.assertIsNone(self.window._onion_status_dialog)
        self.backend.confirmation_code = ''
        self.window._present_relay_setup_confirmation()
        self.window._toggle_onion_status_dialog()
        self.window._toggle_onion_status_dialog()
        self.assertIsNone(self.window._onion_status_dialog)

    def test_polling_batches_apply_owned_content_groups_profiles_and_final_setup_status(self) -> None:
        """One actual polling batch preserves explicit owners and renders final setup feedback after profile changes."""
        self.attach()
        self.backend.drain_profiles.return_value = True
        self.backend.drain_profile_statuses.return_value = True
        self.backend.drain_onion_circuits.return_value = True
        self.backend.drain_address.return_value = True
        self.backend.drain_relay_setup_completed.return_value = True
        self.backend.drain_confirmation_code_consumed.return_value = True
        self.backend.drain_tor_status.return_value = [RelayLogEvent(self.timestamp, 'Bootstrapped 80%: Connecting')]
        self.window.refresh_profile_state(self.backend)
        self.assertEqual(self.window._address_panel._address_value, self.owner)
        self.backend.drain_log_events.return_value = [RelayLogEvent(self.timestamp, 'First log')]
        self.backend.drain_process_failures.return_value = [RelayLogEvent(self.timestamp, 'Worker failed')]
        self.backend.drain_contact_requests.return_value = [self.request()]
        self.backend.drain_public_keys.return_value = [self.key(self.owner)]
        self.window.refresh_relay_content(self.backend)
        self.assertIn('First log', self.window._log.toPlainText())
        self.assertIn('Worker failed', self.window._log.toPlainText())
        self.assertIn((self.owner, self.remote), self.window._contact_request_cards_by_address)
        event = RelayGroupEvent(self.timestamp, DatagramHeader.GROUP_STRUCTURE, 'GROUP123', '',
                                (self.remote,), self.other)
        self.backend.drain_group_events.return_value = [event]
        self.window.refresh_group_state(self.backend)
        self.assertEqual(self.window._unread_by_profile[self.other][self.window.TAB_GROUPS], 1)
        self.window.report_backend_start_failure('Unavailable')
        self.assertIn('Relay backend startup failed: Unavailable', self.window._log.toPlainText())

    def test_migration_queue_events_keep_profile_scope_and_close_only_confirmed_cards(self) -> None:
        """Route notices, typing feedback, and authenticated closures by their exact owner."""
        owner_key = nick_to_profile_pub_key('Work')
        self.owner = owner_key.onion_address
        self.backend.profiles = (RelayProfile(self.owner, '', True), RelayProfile(self.other, '', False))
        self.backend.active_profile_address = self.owner
        self.attach()
        request_code  = ConfirmationCode.from_hex('ab')
        response_code = ConfirmationCodeMigration.from_hex('0ab')
        requests      = [RelayMigrationRequest(self.timestamp, self.remote, self.sender, owner, request_code)
                         for owner in (self.owner, self.other)]
        responses     = [RelayMigrationResponse(self.timestamp, self.remote, self.sender, owner, response_code)
                         for owner in (self.owner, self.other)]
        self.backend.drain_migration_requests.return_value = requests
        self.backend.drain_migration_responses.return_value = responses
        self.window.refresh_relay_content(self.backend)
        request_page  = self.window._migration_requests_page
        response_page = self.window._migration_responses_page
        self.assertEqual(set(request_page._cards), {(self.owner, self.remote), (self.other, self.remote)})
        self.assertEqual(set(response_page._cards), {(self.owner, self.remote), (self.other, self.remote)})
        self.assertTrue(request_page._cards[(self.other, self.remote)].isHidden())
        self.assertTrue(response_page._cards[(self.other, self.remote)].isHidden())
        self.assertEqual(self.window._unread_by_profile[self.other][self.window.TAB_MIGRATION_REQUESTS], 1)
        self.assertEqual(self.window._unread_by_profile[self.other][self.window.TAB_MIGRATION_RESPONSES], 1)

        request_page.select_request((self.owner, self.remote))
        self.backend.drain_migration_requests.return_value = []
        self.backend.drain_migration_responses.return_value = []
        self.backend.drain_partial_address_changes.return_value = [RelayPartialTFCAddress(self.timestamp, self.sender, self.owner)]
        self.window.refresh_relay_content(self.backend)
        self.assertEqual(request_page._partial_address_by_profile[self.owner], self.sender)

        contact_key = create_contact().onion_pub_key
        self.backend.drain_migration_request_closures.return_value = [DatagramCloseMigrationRequest(owner_key, contact_key)]
        self.backend.drain_migration_response_closures.return_value = [DatagramCloseMigrationResponse(owner_key, contact_key)]
        self.window._activate_scoped_tab(self.window.TAB_MIGRATION_REQUESTS)
        self.window.refresh_relay_content(self.backend)
        self.backend.remove_cached_migration_request.assert_called_once_with(self.remote, self.owner)
        self.backend.remove_cached_migration_response.assert_called_once_with(self.remote, self.owner, completed=True)
        self.assertEqual(set(request_page._cards), {(self.other, self.remote)})
        self.assertEqual(set(response_page._cards), {(self.other, self.remote)})
        self.assertTrue(self.window._is_tab_active(self.window.TAB_CONTACT_REQUESTS))

    def test_migration_response_replay_and_hidden_code_do_not_increment_unread_again(self) -> None:
        """Retain one response and its unread count when the same notice is repeated or hidden."""
        self.attach()
        response = RelayMigrationResponse(self.timestamp, self.remote, self.sender, self.other,
                                           ConfirmationCodeMigration.from_hex('0ab'))
        self.window._append_migration_responses([response])
        card = self.window._migration_responses_page._cards[(self.other, self.remote)]
        self.window._append_migration_responses([response])
        hidden = RelayMigrationResponse(self.timestamp, self.remote, self.sender, self.other)
        self.window._append_migration_responses([hidden])
        self.assertIs(self.window._migration_responses_page._cards[(self.other, self.remote)], card)
        self.assertEqual(self.window._unread_by_profile[self.other][self.window.TAB_MIGRATION_RESPONSES], 1)
        self.assertTrue(card._code_value.isHidden())
        self.backend.remove_cached_migration_response.assert_not_called()

    def test_migration_closures_without_backend_leave_both_notices_available(self) -> None:
        """Keep unpersisted cards in place when the backend is unavailable."""
        request  = RelayMigrationRequest(self.timestamp, self.remote, self.sender, self.owner)
        response = RelayMigrationResponse(self.timestamp, self.remote, self.sender, self.owner)
        self.window._append_migration_requests([request])
        self.window._append_migration_responses([response])
        self.window._close_migration_request(self.owner, self.remote)
        self.window._close_migration_response(self.owner, self.remote)
        self.assertIn((self.owner, self.remote), self.window._migration_requests_page._cards)
        self.assertIn((self.owner, self.remote), self.window._migration_responses_page._cards)
        self.backend.remove_cached_migration_request.assert_not_called()
        self.backend.remove_cached_migration_response.assert_not_called()

    def test_failed_migration_closures_log_errors_preserve_cards_and_allow_background_retry(self) -> None:
        """Remove cards only after their cache dismissal succeeds under the captured profile."""
        self.attach()
        request  = RelayMigrationRequest(self.timestamp, self.remote, self.sender, self.other)
        response = RelayMigrationResponse(self.timestamp, self.remote, self.sender, self.other)
        self.window._append_migration_requests([request])
        self.window._append_migration_responses([response])
        for failure in (CheckInputError('bad input'), OSError('disk full'),
                         ValidationError('invalid cache'), ValueError('bad address')):
            with self.subTest(failure=type(failure).__name__):
                self.backend.remove_cached_migration_request.side_effect = failure
                self.backend.remove_cached_migration_response.side_effect = failure
                self.window._close_migration_request(self.other, self.remote)
                self.window._close_migration_response(self.other, self.remote)
                self.assertIn((self.other, self.remote), self.window._migration_requests_page._cards)
                self.assertIn((self.other, self.remote), self.window._migration_responses_page._cards)
                self.assertIn(f'Could not close migration request: {failure}', self.window._log.toPlainText())
                self.assertIn(f'Could not close migration response: {failure}', self.window._log.toPlainText())
        self.backend.remove_cached_migration_request.side_effect = None
        self.backend.remove_cached_migration_response.side_effect = None
        self.window._close_migration_request(self.other, self.remote)
        self.window._close_migration_response(self.other, self.remote)
        self.assertEqual(self.window._migration_requests_page._cards, {})
        self.assertEqual(self.window._migration_responses_page._cards, {})
        self.backend.remove_cached_migration_request.assert_called_with(self.remote, self.other)
        self.backend.remove_cached_migration_response.assert_called_with(self.remote, self.other, completed=False)
        self.assertEqual(self.backend.active_profile_address, self.owner)

    def test_circuits_and_group_lookup_bind_the_full_selected_or_captured_profile(self) -> None:
        """Circuit filtering and WHOIS never derive a local owner from the remote account."""
        self.window._sync_onion_circuit_tab()
        self.window._request_group_member_whois(self.remote)
        self.window._request_group_member_refresh('GROUP123', (self.remote,))
        self.attach()
        self.window._known_contact_addresses.add((self.owner, self.remote))
        self.backend.contact_circuits = {(self.other, self.sender): RelayContactCircuits(self.other, self.sender)}
        self.window._sync_onion_circuit_tab()
        self.assertEqual(set(self.window._circuit_page._sections), {(self.owner, self.remote)})
        self.window._request_group_member_whois(self.remote, self.other)
        self.window._request_group_member_whois(self.sender)
        self.assertEqual(self.backend.request_group_member_whois.call_args_list,
                         [call(self.remote, self.other), call(self.sender, self.owner)])
        self.window._request_group_member_refresh('GROUP123', (self.remote, 123, self.sender))
        self.backend.request_group_member_refresh.assert_called_once_with('GROUP123', (self.remote, self.sender), self.owner)
        self.window._add_unknown_group_address(self.sender)
        self.assertIn((self.owner, self.sender), self.window._contact_request_cards_by_address)

    def test_group_id_whois_button_requests_the_selected_groups_captured_profile(self) -> None:
        """Keep the selected group's owner even when the backend's active profile has changed."""
        group_id = str(GroupID(b'abcd'))
        self.window._request_group_id_whois(group_id, self.owner)
        self.backend.request_group_id_whois.assert_not_called()
        self.attach()
        self.window._activate_scoped_tab(self.window.TAB_GROUPS)
        event = RelayGroupEvent(self.timestamp, DatagramHeader.GROUP_STRUCTURE, group_id, '',
                                (self.remote,), self.owner)
        self.window._groups_page.apply_events([event])
        self.assertEqual(self.window._groups_page._group_id_label.text(), group_id)
        self.assertTrue(self.window._groups_page._group_id_label.isVisible())
        self.backend.active_profile_address = self.other

        QTest.mouseClick(self.window._groups_page._group_id_label, Qt.MouseButton.LeftButton)
        self.backend.request_group_id_whois.assert_not_called()
        QTest.mouseClick(self.window._groups_page._group_id_whois_button, Qt.MouseButton.LeftButton)

        self.backend.request_group_id_whois.assert_called_once_with(group_id, self.owner)
        self.backend.request_group_member_whois.assert_not_called()

    def test_group_id_lookup_errors_are_logged_and_allow_retry_from_the_page(self) -> None:
        """Contain expected lookup failures at the Qt callback and retain the requested owner."""
        self.attach()
        group_id = str(GroupID(b'abcd'))

        for error in (CheckInputError('bad input'), ValidationError('invalid group'), ValueError('bad address')):
            with self.subTest(error=type(error).__name__):
                self.backend.request_group_id_whois.side_effect = error
                self.window._groups_page.group_id_whois_requested.emit(group_id, self.other)
                self.assertIn(f'Could not look up group name: {error}', self.window._log.toPlainText())

        self.backend.request_group_id_whois.side_effect = None
        self.window._groups_page.group_id_whois_requested.emit(group_id, self.other)
        self.assertEqual(self.backend.request_group_id_whois.call_args_list, [call(group_id, self.other)] * 4)
        self.assertEqual(self.backend.active_profile_address, self.owner)

    def test_group_deletion_dispatch_and_acknowledgment(self) -> None:
        """Log dispatch failures and remove only the acknowledged profile's row."""
        profile  = nick_to_profile_pub_key('Work')
        group_id = GroupID(b'abcd')
        owner    = profile.onion_address
        page     = self.window._groups_page
        page.group_deletion_requested.emit(group_id.hr_value, owner)
        self.backend.request_group_deletion.assert_not_called()
        self.attach()
        page.set_profile(owner)
        page.apply_events([RelayGroupEvent(self.timestamp, DatagramHeader.GROUP_STRUCTURE,
                                           group_id.hr_value, '', (), owner)])
        self.backend.request_group_deletion.side_effect = OSError('queue closed')
        page.group_deletion_requested.emit(group_id.hr_value, owner)
        self.assertIn('Could not delete group tab: queue closed', self.window._log.toPlainText())
        self.assertEqual(page._group_list.count(), 1)

        self.backend.request_group_deletion.side_effect = None
        page.group_deletion_requested.emit(group_id.hr_value, owner)
        self.assertEqual(self.backend.request_group_deletion.call_args_list, [call(group_id.hr_value, owner)] * 2)
        self.assertEqual(page._group_list.count(), 1)
        self.backend.drain_group_events.return_value = [RelayGroupDeletion(profile, group_id)]
        self.window.refresh_group_state(self.backend)
        self.assertEqual(page._group_list.count(), 0)
        self.assertNotIn(owner, self.window._unread_by_profile)

    def test_startup_queue_events_reach_the_final_status_popover_and_log(self) -> None:
        """Real Relay queue decoding delivers completed setup to both native presentation surfaces."""
        queues = RelayQueue()
        for queue in vars(queues).values():
            if isinstance(queue, Queue):
                self.addCleanup(queue.close)
        backend = RelayProgram(self.arguments, queues, self.backend.gateway, [], RelaySettings())
        self.window._backend = backend
        queues.relay_gui_profiles.put(((self.owner, '7f', True),))
        queue_relay_gui_profile_status(queues, self.owner, True, 'Profile U:aaaaa is online.')
        queue_relay_gui_tor_status(queues, ONION_SERVICES_RUNNING)
        queue_relay_gui_setup_completed(queues)
        # Multiprocessing queue feeders publish asynchronously; poll until every channel has arrived.
        for _attempt in range(1000):
            self.window._poll_backend()
            dialog = self.window._onion_status_dialog
            if (dialog is not None and dialog._status_label.text() == 'All Onion Services are now running'
                    and backend.profiles and backend.profiles[0].online
                    and ONION_SERVICES_RUNNING in self.window._log.toPlainText()):
                break
            QTest.qWait(1)
        self.assertEqual(backend.tor_status, ONION_SERVICES_RUNNING)
        self.assertEqual(backend.profiles, (RelayProfile(self.owner, '7f', True),))
        self.assertIsNotNone(self.window._onion_status_dialog)
        dialog = cast(OnionServiceStatusDialog, self.window._onion_status_dialog)
        self.assertEqual(dialog._status_label.text(), 'All Onion Services are now running')
        self.assertIn(ONION_SERVICES_RUNNING, self.window._log.toPlainText())

    def test_native_profile_tabs_route_circuits_without_exposing_them_in_status(self) -> None:
        """Profile navigation filters complete route identities and preserves reveals only for unchanged snapshots."""
        hops = (RelayCircuitHop('guard', 'GuardNode', '192.0.2.1', 'fi'),
                RelayCircuitHop('middle', 'MiddleNode', '192.0.2.2', 'us'),
                RelayCircuitHop('rendezvous', 'RendezvousNode', '192.0.2.3', 'de'))
        outgoing = RelayOnionCircuit(self.remote, '7', 'HS_CLIENT_REND', hops)
        incoming = RelayOnionCircuit(self.owner, '8', 'HS_SERVICE_REND', hops)
        self.backend.contact_circuits = {
            (self.owner, self.remote): RelayContactCircuits(self.owner, self.remote, outgoing, incoming),
            (self.other, self.sender): RelayContactCircuits(
                self.other, self.sender, incoming=RelayOnionCircuit(self.other, '11', 'HS_SERVICE_REND', hops)),
        }
        self.attach()
        self.window._profile_tabs.setCurrentIndex(self.window._profile_tabs.profile_index(self.owner))
        self.window._tabs.setCurrentIndex(self.window._scoped_tab_indices[self.window.TAB_TOR_CIRCUIT])
        self.window._sync_onion_circuit_tab()
        self.window._open_onion_status_dialog()
        self.app.processEvents()
        self.assertFalse(hasattr(self.window._onion_status_dialog, '_circuit_view'))
        self.assertIs(self.window._tabs.currentWidget(), self.window._circuit_page)
        self.assertEqual(set(self.window._circuit_page._sections), {(self.owner, self.remote)})
        section = self.window._circuit_page._sections[(self.owner, self.remote)]
        QTest.mouseClick(section._toggle, Qt.MouseButton.LeftButton)
        labels = '\n'.join(label.text() for label in section.findChildren(QLabel))
        self.assertIn(f'TFC Relay client for profile U:{self.owner[:5]}', labels)
        self.assertIn(f'TFC Relay Onion Service for profile U:{self.owner[:5]}', labels)
        reveal = section._outgoing_view.findChildren(MaskedAddressWidget)[-1]
        QTest.mouseClick(reveal._toggle_button, Qt.MouseButton.LeftButton)
        self.window._sync_onion_circuit_tab()
        self.assertIs(section._outgoing_view.findChildren(MaskedAddressWidget)[-1], reveal)
        self.assertEqual(reveal._toggle_button.text(), 'Hide')
        self.assertEqual(reveal._address_label.text(), '192.0.2.3')
        self.backend.contact_circuits[(self.owner, self.remote)] = RelayContactCircuits(
            self.owner, self.remote, RelayOnionCircuit(self.remote, '13', 'HS_CLIENT_REND', hops), incoming)
        self.window._sync_onion_circuit_tab()
        self.assertFalse(section._details.isHidden())
        replacement = section._outgoing_view.findChildren(MaskedAddressWidget)[-1]
        self.assertEqual(replacement._toggle_button.text(), 'Show')
        self.assertNotEqual(replacement._address_label.text(), '192.0.2.3')
        self.window._profile_tabs.setCurrentIndex(self.window._profile_tabs.profile_index(self.other))
        self.app.processEvents()
        self.assertEqual(set(self.window._circuit_page._sections), {(self.other, self.sender)})
        section = self.window._circuit_page._sections[(self.other, self.sender)]
        QTest.mouseClick(section._toggle, Qt.MouseButton.LeftButton)
        labels = '\n'.join(label.text() for label in section.findChildren(QLabel))
        self.assertIn(f'TFC Relay Onion Service for profile U:{self.other[:5]}', labels)
        self.assertNotIn(f'profile U:{self.owner[:5]}', labels)
        self.window._profile_tabs.setCurrentIndex(RelayProfileTabBar.LOG_INDEX)
        self.assertIs(self.window._workspace_stack.currentWidget(), self.window._log)

    def test_fingerprint_printing_opens_captured_export_pdf_with_system_reader(self) -> None:
        """Open the account-free export PDF and report its path if no reader is available."""
        export = RelayFingerprintExport(self.timestamp, b'u' * 32, b'c' * 32)
        self.window._append_fingerprints([export])
        export_key = fingerprint_export_key(export)
        pdf_path = str(Path(self.directory.name) / 'fingerprints.pdf')
        with patch('src.gui.relay.application_shell.window_shell.write_temporary_fingerprint_pdf', return_value=pdf_path) as pdf, \
                patch('src.gui.relay.application_shell.window_shell.QDesktopServices.openUrl', return_value=True) as open_url:
            self.window._print_fingerprint_export('unknown')
            pdf.assert_not_called()
            open_url.assert_not_called()
            self.window._print_fingerprint_export(export_key)
            pdf.assert_called_once_with(ordered_fingerprint_entries(export), directory='/dev/shm', truncate_addresses=False)
            self.assertEqual(open_url.call_count, 1)
            self.assertEqual(open_url.call_args.args[0].toLocalFile(), pdf_path)
        with patch('src.gui.relay.application_shell.window_shell.write_temporary_fingerprint_pdf', return_value=pdf_path), \
                patch('src.gui.relay.application_shell.window_shell.QDesktopServices.openUrl', return_value=False):
            self.window._print_fingerprint_export(export_key)
        self.assertIn(f'Fingerprint PDF was written to {pdf_path}', self.window._log.toPlainText())

    def test_fingerprint_pdf_failure_keeps_export_available_without_opening_reader(self) -> None:
        """Report expected PDF errors and retain the captured export for retry."""
        export = RelayFingerprintExport(self.timestamp, b'u' * 32, b'c' * 32)
        self.window._append_fingerprints([export])
        export_key = fingerprint_export_key(export)
        card = self.window._fingerprint_cards_by_key[export_key]

        for error in (OSError('Disk full'), RuntimeError('PDF writer failed'), ValueError('Invalid PDF data')):
            with self.subTest(error=type(error).__name__), \
                    patch('src.gui.relay.application_shell.window_shell.write_temporary_fingerprint_pdf',
                          side_effect=error) as pdf, \
                    patch('src.gui.relay.application_shell.window_shell.QDesktopServices.openUrl') as open_url:
                self.window._print_fingerprint_export(export_key)
                pdf.assert_called_once_with(ordered_fingerprint_entries(export), directory='/dev/shm', truncate_addresses=False)
                open_url.assert_not_called()
                self.assertIn(f'Fingerprint PDF export failed: {error}', self.window._log.toPlainText())
                self.assertNotIn('Opened fingerprint PDF', self.window._log.toPlainText())
                self.assertNotIn('Fingerprint PDF was written', self.window._log.toPlainText())
                self.assertIs(self.window._fingerprint_exports_by_key[export_key], export)
                self.assertIs(self.window._fingerprint_cards_by_key[export_key], card)

    def test_program_entrypoint_preserves_launch_arguments_and_defers_backend_start_to_its_owner(self) -> None:
        """Process setup precedes GUI construction and the event loop controls the exit code."""
        with patch('src.gui.relay.application_shell.window_shell.process_arguments_relay', return_value=self.arguments), \
                patch('src.gui.relay.application_shell.window_shell.setup_working_dir') as directory, \
                patch('src.gui.relay.application_shell.window_shell.configure_multiprocessing_start_method') as configure, \
                patch('src.gui.relay.application_shell.window_shell.QApplication') as application, \
                patch('src.gui.relay.application_shell.window_shell.RelayMainWindow') as window, \
                patch('src.gui.relay.application_shell.window_shell.configure_application_identity') as identity, \
                patch('src.gui.relay.application_shell.window_shell.apply_dark_theme'), \
                patch('src.gui.relay.application_shell.window_shell.QTimer.singleShot') as timer:
            application.return_value.exec.return_value = 7
            self.assertEqual(run_relay_program(), 7)
            identity.assert_called_once_with(application.return_value, 'tfc-relay', 'tfc-relay-tails')
            directory.assert_called_once_with(self.arguments.local_test_profile)
            configure.assert_called_once_with()
            window.assert_called_once_with(self.arguments)
            timer.assert_called_once_with(0, window.return_value, window.return_value.start_backend)

    def test_program_launch_test_delegates_without_scheduling_backend_start(self) -> None:
        """Show the Relay shell and return its launch-test result before normal startup."""
        arguments = replace(self.arguments, launch_test=True)

        def run_launch_test(app: QApplication, window: RelayMainWindow) -> int:
            """Require the probe to receive the visible shell and application."""
            self.assertIs(app, self.app)
            self.assertIs(window, self.window)
            self.assertTrue(window.isVisible())
            return 19

        with (patch('src.gui.relay.application_shell.window_shell.process_arguments_relay', return_value=arguments),
              patch('src.gui.relay.application_shell.window_shell.setup_working_dir'),
              patch('src.gui.relay.application_shell.window_shell.configure_multiprocessing_start_method'),
              patch('src.gui.relay.application_shell.window_shell.QApplication', return_value=self.app),
              patch('src.gui.relay.application_shell.window_shell.RelayMainWindow', return_value=self.window) as shell,
              patch('src.gui.relay.application_shell.window_shell.configure_application_identity'),
              patch('src.gui.relay.application_shell.window_shell.apply_dark_theme'),
              patch('src.gui.relay.application_shell.window_shell.run_launch_test', side_effect=run_launch_test) as launch_test,
              patch('src.gui.relay.application_shell.window_shell.QTimer.singleShot') as timer,
              patch.object(self.app, 'exec') as event_loop,
              patch('src.gui.relay.application_shell.window_shell.shred_databases') as shred):
            self.assertEqual(run_relay_program(), 19)

        shell.assert_called_once_with(arguments)
        launch_test.assert_called_once_with(self.app, self.window)
        timer.assert_not_called()
        event_loop.assert_not_called()
        shred.assert_not_called()

    def test_program_quit_preserves_wipe_intent_and_requires_workers_stopped_before_shredding(self) -> None:
        """Shred after a confirmed wipe only when all Relay workers have stopped."""
        stopped = Mock()
        running = Mock()
        stopped.is_alive.return_value = False
        running.is_alive.return_value = True

        arguments = replace(self.arguments, qubes=BoolQubes(True))
        for name, wipe_requested, backend in (
                ('normal', False, Mock(process_list=[running])),
                ('absent', True, None),
                ('empty', True, Mock(process_list=[])),
                ('stopped', True, Mock(process_list=[stopped])),
                ('running', True, Mock(process_list=[stopped, running]))):
            with self.subTest(shutdown=name):
                app    = Mock()
                window = Mock(backend=backend, wipe_requested=wipe_requested)

                def quit_event_loop() -> int:
                    """Record wipe intent before the closed window releases its state."""
                    callback = app.aboutToQuit.connect.call_args.args[0]
                    callback()
                    window.wipe_requested = False
                    return 7

                def shred_databases(program_id: ProgramID) -> None:
                    """Require event-loop completion and callback release before destruction."""
                    self.assertIs(program_id, ProgramID.RP)
                    self.assertFalse(window.wipe_requested)
                    app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])

                app.exec.side_effect = quit_event_loop
                with (patch('src.gui.relay.application_shell.window_shell.process_arguments_relay', return_value=arguments),
                      patch('src.gui.relay.application_shell.window_shell.setup_working_dir'),
                      patch('src.gui.relay.application_shell.window_shell.configure_multiprocessing_start_method'),
                      patch('src.gui.relay.application_shell.window_shell.QApplication', return_value=app),
                      patch('src.gui.relay.application_shell.window_shell.RelayMainWindow', return_value=window),
                      patch('src.gui.relay.application_shell.window_shell.configure_application_identity') as identity,
                      patch('src.gui.relay.application_shell.window_shell.apply_dark_theme'),
                      patch('src.gui.relay.application_shell.window_shell.QTimer.singleShot'),
                      patch('src.gui.relay.application_shell.window_shell.shred_databases', side_effect=shred_databases) as shred):
                    if name == 'running':
                        with self.assertRaisesRegex(RuntimeError, 'Wipe failed: Relay workers are still running.'):
                            run_relay_program()
                        shred.assert_not_called()
                    else:
                        self.assertEqual(run_relay_program(), 7)
                        if wipe_requested:
                            shred.assert_called_once_with(ProgramID.RP)
                        else:
                            shred.assert_not_called()

                identity.assert_called_once_with(app, 'tfc-relay-qubes', None)
                app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])

    def test_program_event_loop_failure_disconnects_quit_callback_without_shredding(self) -> None:
        """Release the shutdown callback, preserve local data, and raise the event-loop error."""
        app = Mock()
        app.exec.side_effect = RuntimeError('Event loop failed')
        window = Mock(wipe_requested=True)
        with (patch('src.gui.relay.application_shell.window_shell.process_arguments_relay', return_value=self.arguments),
              patch('src.gui.relay.application_shell.window_shell.setup_working_dir'),
              patch('src.gui.relay.application_shell.window_shell.configure_multiprocessing_start_method'),
              patch('src.gui.relay.application_shell.window_shell.QApplication', return_value=app),
              patch('src.gui.relay.application_shell.window_shell.RelayMainWindow', return_value=window),
              patch('src.gui.relay.application_shell.window_shell.configure_application_identity'),
              patch('src.gui.relay.application_shell.window_shell.apply_dark_theme'),
              patch('src.gui.relay.application_shell.window_shell.QTimer.singleShot'),
              patch('src.gui.relay.application_shell.window_shell.shred_databases') as shred):
            with self.assertRaisesRegex(RuntimeError, 'Event loop failed'):
                run_relay_program()

        app.aboutToQuit.disconnect.assert_called_once_with(app.aboutToQuit.connect.call_args.args[0])
        shred.assert_not_called()

    def test_contact_cache_failure_preserves_the_card_and_selected_identity_until_retry(self) -> None:
        """Disk failure cannot silently lose the visible request or falsely report persistent deletion."""
        self.attach()
        self.window._append_contact_requests([self.request()])
        identity = (self.owner, self.remote)
        self.window._select_contact_request(identity)
        self.backend.remove_cached_contact_request.side_effect = OSError('Disk unavailable')
        self.window._delete_contact_request(identity)
        self.assertIn(identity, self.window._contact_request_cards_by_address)
        self.assertEqual(self.window._selected_contact_request_address, identity)
        self.assertIn('Could not delete contact request: Disk unavailable', self.window._log.toPlainText())
        self.backend.remove_cached_contact_request.side_effect = None
        self.window._request_delete_contact_request(identity)
        self.window._delete_contact_request(identity)
        self.assertIsNone(self.window._selected_contact_request_address)
        self.assertFalse(self.window._contact_request_delete_handle.is_open())
        self.assertEqual(self.backend.remove_cached_contact_request.call_count, 2)

    def test_profile_filtering_hides_manual_drafts_and_pruning_retires_their_confirmation(self) -> None:
        """Manual drafts retain their local owner until its authoritative profile is removed."""
        self.attach()
        self.window._activate_scoped_tab(self.window.TAB_CONTACT_REQUESTS)
        self.window._add_manual_contact_request()
        card = self.window._manual_contact_request_cards[0]
        card._address_input.setText('c')
        card.delete_button.click()
        self.assertTrue(self.window._manual_delete_handle.is_open())
        self.backend.active_profile_address = self.other
        self.window._filter_contact_requests_by_profile()
        self.assertTrue(card.isHidden())
        self.window._focus_manual_contact_request_card(card)
        self.window._filter_contact_requests_by_profile({self.other})
        self.assertEqual(self.window._manual_contact_request_cards, [])
        self.assertFalse(self.window._manual_delete_handle.is_open())

    def test_profile_pruning_retains_the_other_profiles_manual_draft(self) -> None:
        """An authoritative profile removal discards only its draft, preserving remaining entered text."""
        self.attach()
        self.window._add_manual_contact_request()
        kept = self.window._manual_contact_request_cards[0]
        kept._address_input.setText('abc')
        self.backend.active_profile_address = self.other
        self.window._add_manual_contact_request()
        removed = self.window._manual_contact_request_cards[-1]
        removed._address_input.setText('def')
        self.window._filter_contact_requests_by_profile({self.owner})
        self.assertEqual(self.window._manual_contact_request_cards, [kept])
        self.assertEqual(kept._address_input.text(), 'abc')
        self.assertTrue(kept.isHidden())

    def test_added_contacts_remove_ordinary_requests_and_unowned_events_stay_hidden(self) -> None:
        """Backend contact updates dismiss the exact ordinary request without projecting unowned events."""
        self.attach()
        self.window._append_contact_requests([self.request(), RelayContactRequest(self.timestamp, self.sender)])
        self.window._append_public_keys([RelayPublicKey(self.timestamp, self.sender, '')])
        self.assertTrue(self.window._contact_request_cards_by_address[('', self.sender)].isHidden())
        self.assertFalse(self.window._public_key_tabs.isTabVisible(self.window._public_key_tab_index(('', self.sender))))
        self.window._apply_contact_updates([RelayContactUpdate(QueueSignal.RP_ADD_CONTACT_HEADER, self.remote, self.owner)])
        self.assertNotIn((self.owner, self.remote), self.window._contact_request_cards_by_address)
        self.backend.remove_cached_contact_request.assert_called_once_with(self.remote, self.owner)

    def test_idle_polling_and_shutdown_preserve_backend_owner_without_starting_workers(self) -> None:
        """Empty queues are valid and close shuts down the published backend exactly once."""
        self.attach()
        self.window.refresh_relay_content(self.backend)
        self.window.refresh_group_state(self.backend)
        self.window.refresh_profile_state(self.backend)
        self.window._backend = None
        self.window._add_manual_contact_request()
        self.assertEqual(self.window._manual_contact_request_cards[0].profile_address, '')
        with patch('src.gui.relay.application_shell.runtime.RelayRuntimeMixin.stop_backend') as stop:
            self.window.close()
            stop.assert_called_once_with()

    def test_buffer_key_arrival_loads_encrypted_history_and_cached_accent_once(self) -> None:
        """Unlock persisted presentation only on the transition to an available buffer key."""
        self.attach()
        key = BufferKey(b'k' * 32)

        def deliver_key() -> list[RelayPublicKey]:
            """Publish the key as the backend drains its key queue."""
            self.backend.buffer_key = key
            return []

        self.backend.drain_buffer_key.side_effect = deliver_key
        with patch('src.gui.relay.application_shell.window_shell.load_cached_accent_color',
                   return_value='#ff9900') as cached:
            self.window.refresh_relay_content(self.backend)
            self.window.refresh_relay_content(self.backend)
            cached.assert_called_once_with(self.cache, buffer_key=key)
        self.assertEqual(self.history.call_args_list,
                         [call(ProgramID.RP, PacketDirection.RELAY_FROM_SOURCE, buffer_key=key),
                          call(ProgramID.RP, PacketDirection.RELAY_TO_DESTINATION, buffer_key=key)])

    def test_failed_pdf_cleanup_retains_path_for_retry(self) -> None:
        """Log a failed removal and retry the retained PDF on the next cleanup."""
        path = str(Path(self.directory.name) / 'retained.pdf')
        self.window._fingerprint_pdf_paths_by_key['export'] = [path]
        with patch('pathlib.Path.unlink', side_effect=OSError('busy')):
            self.window._remove_fingerprint_pdfs('export')
        self.assertEqual(self.window._fingerprint_pdf_paths_by_key['export'], [path])
        self.assertIn('Fingerprint PDF cleanup failed: busy', self.window._log.toPlainText())
        self.window._remove_fingerprint_pdfs('export')
        self.assertNotIn('export', self.window._fingerprint_pdf_paths_by_key)

    def test_contact_request_limit_evicts_only_oldest_request_of_matching_profile(self) -> None:
        """Bound each profile's request cards without evicting another profile's cards."""
        self.attach()
        self.window._upsert_contact_request(self.remote, self.timestamp, profile_address=self.other)
        self.window._upsert_contact_request(self.remote, self.timestamp, profile_address=self.owner)
        with patch('src.gui.relay.application_shell.window_shell.RelayLimits', Mock(CONTACT_REQUEST_CACHE_SIZE=1)):
            self.window._upsert_contact_request(self.sender, self.timestamp, profile_address=self.owner)
        self.assertEqual(set(self.window._contact_request_cards_by_address),
                         {(self.other, self.remote), (self.owner, self.sender)})

    def test_classification_without_backend_does_not_submit_a_file(self) -> None:
        """Ignore a prompt outcome after its backend has been detached."""
        self.window._classify_file_selected(b'token', Path('selected.txt'))
        self.backend.classify_file.assert_not_called()

    def test_classification_errors_cancel_token_and_show_status(self) -> None:
        """Cancel a failed upload and display expected file failures at the Qt boundary."""
        self.attach()
        path = Path('selected.txt')
        for error in (OSError('Cannot read file'), RuntimeError('Upload unavailable'), ValidationError('Invalid file')):
            with self.subTest(error=type(error).__name__):
                self.backend.classify_file.reset_mock()
                self.backend.classify_file.side_effect = [error, None]
                self.window._classify_file_selected(b'token', path)
                self.assertEqual(self.backend.classify_file.call_args_list,
                                 [call(b'token', path), call(b'token', None)])
                self.assertEqual(self.window.statusBar().currentMessage(), f'Unable to classify file: {error}')
