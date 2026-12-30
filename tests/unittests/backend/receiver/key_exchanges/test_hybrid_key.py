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

from datetime import datetime
from queue import Queue
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

from src.backend.receiver.key_exchanges.hybrid_key import (
    HybridWindowList,
    install_delivered_hybrid_keyset,
    key_ex_hybrid,
    parse_delivered_hybrid_keyset,
    report_hybrid_key_installation,
)
from src.backend.transmitter.commands.profile_contact import serialize_profile_contact_keyset
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import FileReceptionMode, KexStatus, RxCommand
from src.database.db_settings import Settings
from tests.factories import create_contact, nick_to_contact_pub_key, nick_to_profile_pub_key


TS      = datetime(2026, 9, 21, 10, 15)
PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Bob')
NICK    = Nick('Bob')
TX_HK   = HeaderKeyUser(b'A' * 32)
TX_MK   = MessageKeyUser(b'B' * 32)
RX_HK   = HeaderKeyContact(b'C' * 32)
RX_MK   = MessageKeyContact(b'D' * 32)

CONFIRMATION_CODE = ConfirmationCode(b'\xaf')


def valid_command() -> SerializedCommand:
    """Build one valid typed hybrid key-delivery command."""
    payload = serialize_profile_contact_keyset(
        PROFILE, CONTACT, TX_HK, TX_MK, RX_HK, RX_MK, NICK)
    return SerializedCommand(RxCommand.KEY_EX_ECDHE, payload + CONFIRMATION_CODE.raw_bytes)


def receiver_queues() -> RxQueue:
    """Construct Receiver queues with deterministic in-process channels."""
    with patch('src.common.queues.Queue', Queue):
        return RxQueue()


class TestHybridKeyDelivery(unittest.TestCase):
    """Test parsing, state installation, and Receiver window selection."""

    def setUp(self) -> None:
        """Create narrow collaborators and one real installed contact."""
        self.contact  = create_contact('Bob')
        self.contacts = Mock()
        self.contacts.get_contact_by_pub_key.return_value = self.contact
        self.keys     = Mock()
        self.settings = cast(Settings, cast(object, SimpleNamespace(log_messages_by_default       = False,
                                                                    accept_files_by_default       = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                                                    show_notifications_by_default = False)))
        self.system_window  = Mock()
        self.contact_window = Mock()
        self.windows = Mock(spec=HybridWindowList, sys_msg_win=self.system_window)
        self.windows.get_or_create_window.return_value = self.contact_window

    def test_parser_returns_all_typed_directional_fields(self) -> None:
        """Preserve profile, contact, nickname, and every directional key role."""
        delivered, _ = parse_delivered_hybrid_keyset(valid_command())

        self.assertEqual((delivered.profile_pub_key, delivered.contact_pub_key, delivered.nick),
                         (PROFILE, CONTACT, NICK))
        self.assertIsInstance(delivered.tx_header_key, HeaderKeyUser)
        self.assertIsInstance(delivered.tx_message_key, MessageKeyUser)
        self.assertIsInstance(delivered.rx_header_key, HeaderKeyContact)
        self.assertIsInstance(delivered.rx_message_key, MessageKeyContact)
        self.assertEqual((delivered.tx_header_key.raw_bytes, delivered.tx_message_key.raw_bytes,
                          delivered.rx_header_key.raw_bytes, delivered.rx_message_key.raw_bytes),
                         (TX_HK.raw_bytes, TX_MK.raw_bytes, RX_HK.raw_bytes, RX_MK.raw_bytes))

    def test_invalid_payload_is_rejected_before_any_state_change(self) -> None:
        """Translate parser failure without installing contact or key state."""
        command = SerializedCommand(RxCommand.KEY_EX_ECDHE, valid_command().command_bytes[:-1])

        with self.assertRaises(SoftError) as raised:
            key_ex_hybrid(command, TS, self.windows, self.contacts,
                          self.settings, self.keys, receiver_queues())

        self.assertEqual(raised.exception.message,
                         'Error: Received invalid contact key-delivery payload')
        self.contacts.add_contact.assert_not_called()
        self.keys.add_keyset.assert_not_called()
        self.windows.get_or_create_window.assert_not_called()

    def test_install_stores_zero_fingerprints_defaults_and_exact_key_roles(self) -> None:
        """Install metadata and keys under the same profile/contact identity."""
        delivered, _ = parse_delivered_hybrid_keyset(valid_command())

        install_delivered_hybrid_keyset(
            self.contacts, self.settings, self.keys, delivered)

        self.contacts.add_contact.assert_called_once()
        contact_key, nick, tx_fp, rx_fp, status, logging, files, notify, profile = (
            self.contacts.add_contact.call_args.args)
        self.assertEqual((contact_key, nick, status, logging, files, notify, profile),
                         (CONTACT, NICK, KexStatus.NONE, False, FileReceptionMode.ACCEPT_AUTOMATICALLY, False, PROFILE))
        self.assertIsInstance(tx_fp, FingerprintUser)
        self.assertIsInstance(rx_fp, FingerprintContact)
        self.assertEqual(tx_fp.to_bytes(), FingerprintUser.generate_zero_fp().to_bytes())
        self.assertEqual(rx_fp.to_bytes(), FingerprintContact.generate_zero_fp().to_bytes())

        self.keys.add_keyset.assert_called_once()
        contact_key, tx_hk, tx_mk, rx_hk, rx_mk, profile = self.keys.add_keyset.call_args.args
        self.assertEqual((contact_key, profile), (CONTACT, PROFILE))
        self.assertEqual((tx_hk.raw_bytes, tx_mk.raw_bytes, rx_hk.raw_bytes, rx_mk.raw_bytes),
                         (TX_HK.raw_bytes, TX_MK.raw_bytes, RX_HK.raw_bytes, RX_MK.raw_bytes))

    def test_report_selects_composite_window_and_owning_profile(self) -> None:
        """Report success only in the contact's profile-scoped conversation."""
        delivered, code = parse_delivered_hybrid_keyset(valid_command())

        queues       = receiver_queues()
        expected_uid = WindowUID.for_contact(self.contact)

        report_hybrid_key_installation(
            TS, self.windows, self.contacts, queues, delivered, code)

        self.contacts.get_contact_by_pub_key.assert_called_once_with(CONTACT, PROFILE)
        self.windows.get_or_create_window.assert_called_once_with(expected_uid)
        self.system_window.add_new_system_message.assert_called_once_with(TS, 'Successfully added Bob.')
        self.contact_window.add_new_system_message.assert_called_once_with(TS, f'Confirmation code (to Transmitter): {CONFIRMATION_CODE.hr_code}')
        self.assertEqual(queues.receiver_profile_selection.get_nowait(),
                         PROFILE.public_bytes_raw)
        self.assertTrue(queues.receiver_profile_selection.empty())
        self.windows.set_active_rx_window.assert_called_once_with(expected_uid)

    def test_report_without_queues_still_selects_contact_window(self) -> None:
        """Support callers that do not expose a GUI profile-selection queue."""
        delivered, code = parse_delivered_hybrid_keyset(valid_command())

        expected_uid = WindowUID.for_contact(self.contact)

        report_hybrid_key_installation(TS, self.windows, self.contacts, None, delivered, code)

        self.windows.set_active_rx_window.assert_called_once_with(expected_uid)

    def test_entrypoint_installs_state_before_reporting_success(self) -> None:
        """Do not announce a key delivery before both durable updates succeed."""
        events: list[str] = []

        def record_lookup(*_args: object) -> Contact:
            """Record contact lookup and return the installed contact."""
            events.append('lookup')
            return self.contact

        self.contacts.add_contact.side_effect = lambda *_args: events.append('contact')
        self.keys.add_keyset.side_effect      = lambda *_args: events.append('keys')
        self.contacts.get_contact_by_pub_key     .side_effect = record_lookup
        self.system_window.add_new_system_message.side_effect = (lambda *_args, **_kwargs: events.append('report'))

        key_ex_hybrid(valid_command(), TS, self.windows, self.contacts, self.settings, self.keys, receiver_queues())

        self.assertEqual(events, ['contact', 'keys', 'lookup', 'report'])
        self.assertEqual(self.contact_window.add_new_system_message.call_count, 1)

    def test_key_store_failure_prevents_success_reporting(self) -> None:
        """Leave GUI state untouched when key persistence fails."""
        self.keys.add_keyset.side_effect = RuntimeError('database failed')

        with self.assertRaisesRegex(RuntimeError, 'database failed'):
            key_ex_hybrid(valid_command(), TS, self.windows, self.contacts, self.settings, self.keys, receiver_queues())

        self.contacts.get_contact_by_pub_key.assert_not_called()
        self.system_window.add_new_system_message.assert_not_called()
        self.windows.set_active_rx_window.assert_not_called()


if __name__ == '__main__':
    unittest.main()
