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
from typing import cast, Optional as O
from unittest.mock import Mock, patch

from src.backend.receiver.key_exchanges.pre_shared_key import key_ex_psk_reset, key_ex_psk_rx, key_ex_psk_tx
from src.backend.transmitter.commands.profile_contact import serialize_profile_contact_identity, serialize_profile_contact_keyset
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.nick import Nick
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.queues import RxQueue
from src.common.statics import FileReceptionMode, CryptoVarLength, KexStatus, KexType, RxCommand
from src.database.db_settings import Settings
from tests.factories import create_contact, nick_to_contact_pub_key, nick_to_profile_pub_key


TS      = datetime(2026, 9, 21, 14, 15)
PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Alice')
NICK    = Nick('Alice')
TX_HK   = HeaderKeyUser(b'A' * 32)
TX_MK   = MessageKeyUser(b'B' * 32)
RX_HK   = HeaderKeyContact(b'C' * 32)
RX_MK   = MessageKeyContact(b'D' * 32)

CONFIRM_CODE   = ConfirmationCode(b'\x42')
PSK_IDENTIFIER = b'I' * CryptoVarLength.BLAKE2_DIGEST


def identity_command(header: RxCommand) -> SerializedCommand:
    """Build a profile-scoped contact identity command."""
    payload = serialize_profile_contact_identity(PROFILE, CONTACT)
    if header == RxCommand.KEY_EX_PSK_RX:
        payload += PSK_IDENTIFIER + CONFIRM_CODE.raw_bytes
    return SerializedCommand(header, payload)


def keyset_command(rx_hk: HeaderKeyContact = RX_HK, rx_mk: MessageKeyContact = RX_MK) -> SerializedCommand:
    """Build a PSK setup command with legacy receive fields by default."""
    payload = serialize_profile_contact_keyset(
        PROFILE, CONTACT, TX_HK, TX_MK, rx_hk, rx_mk, NICK,
        kex_type=KexType.PSK_THUMB_DRIVE)
    return SerializedCommand(RxCommand.KEY_EX_PSK_TX, payload + CONFIRM_CODE.raw_bytes)


def receiver_queues() -> RxQueue:
    """Construct Receiver queues with deterministic in-process channels."""
    with patch('src.common.queues.Queue', Queue):
        return RxQueue()


class PSKFixture(unittest.TestCase):
    """Provide narrow profile-aware stores and windows."""

    def setUp(self) -> None:
        """Create collaborators shared by the PSK command tests."""
        self.contact = create_contact(
            kex_status=KexStatus.PSK_NO_RX_PSK)
        self.contacts = Mock()
        self.contacts.get_contact_by_pub_key.return_value = self.contact
        self.keys     = Mock()
        self.keys.get_psk_identifier.return_value = PSK_IDENTIFIER

        self.settings = cast(Settings, cast(object, SimpleNamespace(log_messages_by_default       = False,
                                                                    accept_files_by_default       = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                                                    show_notifications_by_default = False)))
        self.system_window  = Mock()
        self.contact_window = Mock()
        self.windows        = Mock(sys_msg_win=self.system_window)
        self.windows.get_or_create_window.return_value = self.contact_window


class TestPSKTx(PSKFixture):
    """Test installation of sender-side PSK material."""

    def test_invalid_delivery_is_rejected_before_persistent_or_gui_effects(self) -> None:
        """Translate malformed fields without installing partial state."""
        command = SerializedCommand(RxCommand.KEY_EX_PSK_TX, keyset_command().command_bytes[:-1])

        with self.assertRaises(SoftError) as raised:
            key_ex_psk_tx(command, TS, self.windows, self.contacts, self.settings, self.keys)

        self.assertEqual(raised.exception.message,
                         'Error: Received invalid contact key-delivery payload')
        self.contacts.add_contact.assert_not_called()
        self.keys.add_keyset.assert_not_called()
        self.system_window.add_new_system_message.assert_not_called()

    def test_legacy_delivery_installs_tx_keys_and_zero_rx_placeholders(self) -> None:
        """Replace legacy random receive fields with zero keys while preserving Tx keys."""
        key_ex_psk_tx(keyset_command(), TS, self.windows, self.contacts,
                      self.settings, self.keys)

        self.contacts.add_contact.assert_called_once()
        contact_key, nick, tx_fp, rx_fp, status, logging, files, notify, profile, kex_type = (
            self.contacts.add_contact.call_args.args)

        self.assertEqual((contact_key, nick, status,                  logging, files, notify, profile),
                         (CONTACT,     NICK, KexStatus.PSK_NO_RX_PSK, False,   FileReceptionMode.ACCEPT_AUTOMATICALLY,  False,  PROFILE))
        self.assertEqual(kex_type, KexType.PSK_THUMB_DRIVE)

        self.assertIsInstance(tx_fp, FingerprintUser)
        self.assertIsInstance(rx_fp, FingerprintContact)

        self.assertEqual(tx_fp.to_bytes(), FingerprintUser.generate_zero_fp().to_bytes())
        self.assertEqual(rx_fp.to_bytes(), FingerprintContact.generate_zero_fp().to_bytes())

        self.keys.add_keyset.assert_called_once()
        key_args = self.keys.add_keyset.call_args.kwargs

        self.assertEqual((key_args['onion_pub_key'], key_args['profile_pub_key']),
                         (CONTACT,                   PROFILE))

        self.assertEqual(key_args['tx_hk'].raw_bytes, TX_HK.raw_bytes)
        self.assertEqual(key_args['tx_mk'].raw_bytes, TX_MK.raw_bytes)

        self.assertIsInstance(key_args['rx_hk'], HeaderKeyContact)
        self.assertIsInstance(key_args['rx_mk'], MessageKeyContact)

        self.assertTrue(key_args['rx_hk'].is_zero_key)
        self.assertTrue(key_args['rx_mk'].is_zero_key)

        expected_uid = WindowUID.for_contact(self.contact)
        self.contacts.get_contact_by_pub_key.assert_called_once_with(CONTACT, PROFILE)
        self.windows.get_or_create_window.assert_called_once_with(expected_uid)
        self.system_window .add_new_system_message.assert_called_once_with(TS, f'Added Tx-side PSK for Alice ({CONTACT.short_address}).')
        self.contact_window.add_new_system_message.assert_called_once_with(TS, f'Confirmation code (to Transmitter): {CONFIRM_CODE.hr_code}')
        self.windows.set_active_rx_window.assert_called_once_with(expected_uid)

    def test_delivery_accepts_zero_receive_placeholders(self) -> None:
        """Install the current Transmitter's all-zero receive fields."""
        command = keyset_command(HeaderKeyContact.generate_zero_key(), MessageKeyContact.generate_zero_key())
        key_ex_psk_tx(command, TS, self.windows, self.contacts, self.settings, self.keys)

        self.keys.add_keyset.assert_called_once()
        key_args = self.keys.add_keyset.call_args.kwargs
        self.assertTrue(key_args['rx_hk'].is_zero_key)
        self.assertTrue(key_args['rx_mk'].is_zero_key)

    def test_key_store_failure_prevents_success_reporting(self) -> None:
        """Do not report a usable PSK contact when key persistence fails."""
        self.keys.add_keyset.side_effect = RuntimeError('database failed')

        with self.assertRaisesRegex(RuntimeError, 'database failed'):
            key_ex_psk_tx(keyset_command(), TS, self.windows, self.contacts,
                          self.settings, self.keys)

        self.contacts.get_contact_by_pub_key     .assert_not_called()
        self.system_window.add_new_system_message.assert_not_called()
        self.windows.set_active_rx_window        .assert_not_called()


class TestPSKRx(PSKFixture):
    """Test validation and GUI delegation for receive-side PSK import."""

    def invoke(self,
               command : O[SerializedCommand] = None,
               queues  : O[RxQueue]           = None,
               ) -> None:
        """Request PSK import using the fixture dependencies."""
        key_ex_psk_rx(command or identity_command(RxCommand.KEY_EX_PSK_RX),
                      TS, self.windows, self.contacts, self.settings,
                      self.keys, queues or receiver_queues())

    def assert_contact_error(self, message: str) -> None:
        """Check a contact-window SoftError and absence of GUI delegation."""
        queues = receiver_queues()
        with self.assertRaises(SoftError) as raised:
            self.invoke(queues=queues)

        self.assertEqual(raised.exception.message, message)
        self.contact_window.add_new_system_message.assert_called_once()
        args, kwargs = self.contact_window.add_new_system_message.call_args
        self.assertIsInstance(args[0], datetime)
        self.assertEqual(args[1], message)
        self.assertEqual(kwargs, {})
        self.windows.set_active_rx_window.assert_not_called()
        self.assertTrue(queues.receiver_contact_psk_imports.empty())

    def test_invalid_scope_is_rejected_before_contact_lookup(self) -> None:
        """Reject malformed profile ownership without consulting contact state."""
        command = SerializedCommand(RxCommand.KEY_EX_PSK_RX,
                                    identity_command(RxCommand.KEY_EX_PSK_RX).command_bytes + b'extra')

        with self.assertRaises(SoftError) as raised:
            self.invoke(command)

        self.assertEqual(raised.exception.message, 'Error: Received invalid contact profile scope')
        self.contacts.has_onion_pub_key.assert_not_called()
        self.windows.get_or_create_window.assert_not_called()

    def test_unknown_scoped_contact_is_rejected_before_window_or_key_lookup(self) -> None:
        """Do not resolve a contact by its remote identity alone."""
        self.contacts.has_onion_pub_key.return_value = False

        with self.assertRaises(SoftError) as raised:
            self.invoke()

        self.assertEqual(raised.exception.message, f"Error: Unknown address '{CONTACT.short_address}'.")
        self.assertTrue(raised.exception.clear_before)
        self.contacts.get_contact_by_pub_key.assert_not_called()
        self.keys.has_keyset.assert_not_called()
        self.windows.get_or_create_window.assert_not_called()

    def test_non_psk_contact_is_rejected_before_key_lookup(self) -> None:
        """Require the selected profile and contact to use PSK exchange."""
        self.contacts.has_onion_pub_key.return_value      = True
        self.contacts.get_contact_by_pub_key.return_value = create_contact()

        self.assert_contact_error("Error: Contact 'Alice' does not use PSK.")

        self.keys.has_keyset.assert_not_called()
        self.keys.has_rx_mk.assert_not_called()

    def test_missing_keyset_is_reported_in_contact_window(self) -> None:
        """Require sender-side key state before importing receive material."""
        self.contacts.has_onion_pub_key.return_value = True
        self.keys.has_keyset.return_value            = False

        self.assert_contact_error("Error: Receiver has no keyset for 'Alice'.")

        self.keys.has_keyset.assert_called_once_with(CONTACT, PROFILE)
        self.keys.has_rx_mk.assert_not_called()

    def test_existing_receive_key_is_not_reimported(self) -> None:
        """Acknowledge a repeated request without importing the same key again."""
        self.contacts.has_onion_pub_key.return_value = True
        self.keys.has_keyset.return_value            = True
        self.keys.has_rx_mk.return_value             = True

        queues       = receiver_queues()
        expected_uid = WindowUID.for_contact(self.contact)

        self.invoke(queues=queues)

        self.keys.get_psk_identifier.assert_called_once_with(CONTACT, PROFILE)
        self.keys.has_rx_mk.assert_called_once_with(CONTACT, PROFILE)
        self.system_window.add_new_system_message.assert_called_once_with(
            TS, "Contact PSK for 'Alice' has already been installed.")
        self.contact_window.add_new_system_message.assert_called_once_with(
            TS, f'Confirmation code (to Transmitter): {CONFIRM_CODE.hr_code}')
        self.windows.set_active_rx_window.assert_called_once_with(expected_uid)
        self.assertTrue(queues.receiver_contact_psk_imports.empty())
        self.keys.add_keyset.assert_not_called()

    def test_mismatched_keyset_identifier_prevents_import(self) -> None:
        """Reject a request for stale key material before checking receive keys."""
        self.keys.get_psk_identifier.return_value = b'J' * CryptoVarLength.BLAKE2_DIGEST

        self.assert_contact_error(
            'Error: PSK import request does not match the installed keyset.')

        self.keys.get_psk_identifier.assert_called_once_with(CONTACT, PROFILE)
        self.keys.has_rx_mk.assert_not_called()

    def test_valid_request_notifies_system_log_selects_window_and_queues_uid(self) -> None:
        """Delegate the file picker only after every profile-scoped state check."""
        self.contacts.has_onion_pub_key.return_value = True
        self.keys.has_keyset.return_value            = True
        self.keys.has_rx_mk.return_value             = False

        queues       = receiver_queues()
        expected_uid = WindowUID.for_contact(self.contact)

        with self.assertRaises(SoftError) as raised:
            key_ex_psk_rx(identity_command(RxCommand.KEY_EX_PSK_RX), TS,
                          self.windows, self.contacts, self.settings, self.keys, queues)

        self.assertEqual(raised.exception.message, 'PSK import requires the Receiver GUI file picker.')
        self.assertFalse(raised.exception.output)
        self.keys.get_psk_identifier.assert_called_once_with(CONTACT, PROFILE)
        self.system_window.add_new_system_message.assert_called_once_with(TS, 'Contact PSK import is required.')
        self.contact_window.add_new_system_message.assert_not_called()
        self.windows.set_active_rx_window.assert_called_once_with(expected_uid)
        self.assertEqual(queues.receiver_contact_psk_imports.get_nowait(),
                         expected_uid.raw_bytes)
        self.assertTrue(queues.receiver_contact_psk_imports.empty())


class TestPSKReset(PSKFixture):
    """Test removal and pending-state restoration for PSK contacts."""

    def invoke(self, command: O[SerializedCommand] = None) -> None:
        """Reset the fixture contact's scoped PSK state."""
        key_ex_psk_reset(command or identity_command(RxCommand.KEY_EX_PSK_RESET),
                         TS, self.windows, self.contacts, self.keys)

    def test_invalid_scope_is_rejected_without_state_change(self) -> None:
        """Reject trailing or malformed identity material before lookup."""
        command = SerializedCommand(RxCommand.KEY_EX_PSK_RESET,
                                    identity_command(RxCommand.KEY_EX_PSK_RESET).command_bytes + b'extra')

        with self.assertRaises(SoftError) as raised:
            self.invoke(command)

        self.assertEqual(raised.exception.message, 'Error: Received invalid contact profile scope')
        self.contacts.get_contact_by_pub_key.assert_not_called()
        self.keys.remove_keyset.assert_not_called()

    def test_unknown_contact_is_rejected_without_window_or_key_effect(self) -> None:
        """Translate missing scoped state before creating a conversation window."""
        self.contacts.get_contact_by_pub_key.side_effect = KeyError

        with self.assertRaises(SoftError) as raised:
            self.invoke()

        self.assertEqual(raised.exception.message, f"Error: Unknown address '{CONTACT.short_address}'.")
        self.windows.get_or_create_window.assert_not_called()
        self.keys.remove_keyset.assert_not_called()

    def test_non_psk_contact_is_rejected_before_key_removal(self) -> None:
        """Keep keys for contacts that use another exchange method."""
        self.contacts.get_contact_by_pub_key.return_value = create_contact()

        with self.assertRaises(SoftError) as raised:
            self.invoke()

        self.assertEqual(raised.exception.message, "Error: Contact 'Alice' does not use PSK.")
        self.keys.remove_keyset.assert_not_called()
        self.contacts.store_contacts.assert_not_called()

    def test_reset_removes_scoped_keys_persists_status_and_reports(self) -> None:
        """Return one PSK contact to pending import under its owning profile."""
        events: list[str] = []
        self.keys.remove_keyset.side_effect                   = lambda *_args: events.append('remove')
        self.contacts.store_contacts.side_effect              = lambda:        events.append('store')
        self.system_window.add_new_system_message.side_effect = lambda *_args: events.append('message')

        self.invoke()

        self.keys.remove_keyset.assert_called_once_with(CONTACT, PROFILE)
        self.assertEqual(self.contact.kex_status, KexStatus.PSK_NO_RX_PSK)
        self.contacts.store_contacts.assert_called_once_with()
        self.system_window.add_new_system_message.assert_called_once_with(TS, 'Reset PSK keys for Alice. Waiting for replacement PSK material.')
        self.assertEqual(events, ['remove', 'store', 'message'])

    def test_key_removal_failure_preserves_contact_status_and_feedback(self) -> None:
        """Stop before marking or reporting reset state when key deletion fails."""
        original_status = self.contact.kex_status
        self.keys.remove_keyset.side_effect = RuntimeError('database failed')

        with self.assertRaisesRegex(RuntimeError, 'database failed'):
            self.invoke()

        self.assertEqual(self.contact.kex_status, original_status)
        self.contacts.store_contacts.assert_not_called()
        self.system_window.add_new_system_message.assert_not_called()


if __name__ == '__main__':
    unittest.main()
