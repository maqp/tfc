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

from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, Optional as O
from unittest.mock import Mock, patch

from argon2.exceptions import HashingError

from src.backend.transmitter.key_exchanges.pre_shared_key import PendingPSKExchange, PreSharedKeyBackend, PSKExportDirectoryStatus
from src.common.crypto.argon2_salt import PSKArgon2Salt
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.crypto.password import Password
from src.common.crypto.psk_printable import decode_printable_psk
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.contact import Contact
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import FileReceptionMode, KexStatus, KexType, KeyDBMgmt, KeyLength, RxCommand
from src.common.types_custom import IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from tests.factories import create_contact, nick_to_profile_pub_key


def pending_psk(contact: Contact, *, activated: bool = False) -> PendingPSKExchange:
    """Create outgoing keys and receive placeholders for one pending exchange."""
    return PendingPSKExchange(contact.onion_pub_key, contact.nick,
                              HeaderKeyUser(b'1' * 32),             MessageKeyUser(b'2' * 32),
                              HeaderKeyContact.generate_zero_key(), MessageKeyContact.generate_zero_key(),
                              '/media/contact.psk', contact.profile_pub_key, activated,
                              confirmation_code=ConfirmationCode(b'A'))


class Contacts:
    """Retain profile-owned contacts and record contact mutations."""

    def __init__(self, *contacts: Contact) -> None:
        self.contacts = list(contacts)
        self.added    : O[tuple[Any, ...]] = None
        self.stores   = 0

    def has_onion_pub_key(self, public_key: Any, profile_pub_key: Any) -> bool:
        """Check a profile-scoped contact identity."""
        return any((item.onion_pub_key, item.profile_pub_key) == (public_key, profile_pub_key)
                   for item in self.contacts)

    def get_contacts_for_profile(self, profile_pub_key: Any) -> list[Contact]:
        """Return contacts owned by one profile."""
        return [item for item in self.contacts if item.profile_pub_key == profile_pub_key]

    def get_contact_by_pub_key(self, public_key: Any, profile_pub_key: Any) -> Contact:
        """Resolve an exact profile-owned contact."""
        for item in self.contacts:
            if (item.onion_pub_key, item.profile_pub_key) == (public_key, profile_pub_key):
                return item
        raise KeyError(public_key)

    def get_list_of_contacts(self) -> list[Contact]:
        """Return contacts for account selector resolution."""
        return list(self.contacts)

    def add_contact(self, *fields: Any) -> None:
        """Record the exact contact fields committed after confirmation."""
        self.added = fields

    def store_contacts(self) -> None:
        """Record one persistent update."""
        self.stores += 1


class Backend(PreSharedKeyBackend):
    """Compose the PSK backend with deterministic state and queues."""

    settings               : Any
    queues                 : Any
    contact_list           : Any
    group_list             : Any
    pending_keys           : Any
    onion_service          : Any
    _pending_mlkem1024x448 : Any
    _pending_psk           : Any

    def __init__(self, *contacts: Contact) -> None:
        profile = contacts[0].profile_pub_key if contacts else nick_to_profile_pub_key('Work')
        self.settings = SimpleNamespace(traffic_masking               = False,
                                        max_number_of_contacts        = 10,
                                        log_messages_by_default       = True,
                                        accept_files_by_default       = FileReceptionMode.REJECT_AUTOMATICALLY,
                                        show_notifications_by_default = True,
                                        psk_time_cost                 = IntArgon2TimeCost(3),
                                        psk_memory_cost               = IntArgon2MemoryCost(256 * 1024),
                                        psk_parallelism               = IntArgon2Parallelism(4))
        self.queues       = SimpleNamespace(key_store_mgmt=Queue(), command_packet=Queue(), packet_tracking_events=Queue())
        self.contact_list = Contacts(*contacts)
        self.group_list   = Mock()
        self.pending_keys = Mock()

        self.onion_service = SimpleNamespace(onion_addr_user = profile.onion_address,
                                             short_addr_user = profile.short_address,
                                             profiles        = SimpleNamespace(active_profile_pub_key=profile))

        self._pending_mlkem1024x448 = None
        self._pending_psk           = None

        self._receiver_psk_import_codes = {}


class TestPSKGeneration(unittest.TestCase):
    """Test password generation, export validation, and encrypted material."""

    def test_password_generation_returns_typed_random_password(self) -> None:
        """Expose the dedicated strong-password generator result."""
        generated = Password('correct horse battery staple')
        with patch.object(Password, 'generate', return_value=generated) as generate:
            self.assertIs(PreSharedKeyBackend.generate_psk_password(), generated)
        generate.assert_called_once_with()

    def test_export_directory_accepts_a_real_writable_directory(self) -> None:
        """Create, flush, and remove the probe without leaving files behind."""
        with TemporaryDirectory() as directory:
            self.assertEqual(PreSharedKeyBackend.check_psk_export_directory(directory),
                             PSKExportDirectoryStatus(True))
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_export_directory_rejects_non_directory_and_create_failure(self) -> None:
        """Return stable errors when the destination cannot create a probe."""
        with TemporaryDirectory() as directory:
            missing = str(Path(directory) / 'missing')
            self.assertEqual(PreSharedKeyBackend.check_psk_export_directory(missing).error,
                             'Selected destination is not a directory.')
            with patch('src.backend.transmitter.key_exchanges.pre_shared_key.NamedTemporaryFile',
                       side_effect=OSError):
                status = PreSharedKeyBackend.check_psk_export_directory(directory)
            self.assertEqual(status, PSKExportDirectoryStatus(
                False, 'Selected destination is not writable.'))

    def test_export_directory_cleans_partial_probe_and_handles_cleanup_failure(self) -> None:
        """Attempt cleanup after write and unlink failures without claiming success."""
        with TemporaryDirectory() as directory:
            probe = Mock(name=str(Path(directory) / 'probe'))
            probe.name = str(Path(directory) / 'probe')
            probe.write.side_effect = OSError

            context = Mock()
            context.__enter__ = Mock(return_value=probe)
            context.__exit__  = Mock(return_value=False)

            with patch('src.backend.transmitter.key_exchanges.pre_shared_key.NamedTemporaryFile',
                       return_value=context), \
                    patch('src.backend.transmitter.key_exchanges.pre_shared_key.Path.unlink',
                          side_effect=OSError):
                status = PreSharedKeyBackend.check_psk_export_directory(directory)
            self.assertFalse(status.writable)

            probe.write.side_effect = None
            with patch('src.backend.transmitter.key_exchanges.pre_shared_key.NamedTemporaryFile',
                       return_value=context), \
                    patch('src.backend.transmitter.key_exchanges.pre_shared_key.Path.unlink',
                          side_effect=OSError):
                status = PreSharedKeyBackend.check_psk_export_directory(directory)
            self.assertFalse(status.writable)

            directory_path = Mock()
            directory_path.is_dir.return_value = True
            test_file = Mock()
            test_file.name = 'probe'
            context.__enter__.return_value = test_file
            with patch('src.backend.transmitter.key_exchanges.pre_shared_key.Path',
                       side_effect=[directory_path, None]), \
                    patch('src.backend.transmitter.key_exchanges.pre_shared_key.NamedTemporaryFile',
                          return_value=context):
                status = PreSharedKeyBackend.check_psk_export_directory(directory)
            self.assertFalse(status.writable)

    def test_begin_cleans_address_and_exports_encrypted_psk(self) -> None:
        """Export the encrypted PSK and retain directional keys under the active profile."""
        contact = create_contact('Bob')
        backend = Backend()
        with TemporaryDirectory() as directory, \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.argon2_kdf',
                      return_value=b'K' * 32) as derive, \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_onion_addr') as validate_address, \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_nick') as validate_nick:
            display = backend._begin_psk_contact_add(  # noqa: SLF001
                f' {contact.onion_address[:28]} {contact.onion_address[28:]} ', ' Bob ',
                'password', directory)
            stored = Path(display.file_path).read_bytes()

        pending = backend._pending_psk
        self.assertIsNotNone(pending)
        self.assertEqual(display.contact_nick, 'Bob')
        self.assertEqual(display.contact_address, contact.onion_address)
        self.assertEqual(display.user_address, backend.onion_service.onion_addr_user)
        self.assertEqual(decode_printable_psk(display.printable_psk), stored)
        self.assertEqual(len(stored), 71)
        self.assertEqual(len(display.printable_psk), 125)
        self.assertTrue(display.file_path.endswith(
            f'{backend.onion_service.short_addr_user}.psk - Give to {contact.onion_pub_key.short_address}'))

        validate_address.assert_called_once_with(contact.onion_address, backend.onion_service.onion_addr_user)
        validate_nick.assert_called_once()
        derive.assert_called_once()
        self.assertEqual(derive.call_args.args[2:], (3, 256 * 1024, 4))
        self.assertEqual(stored[16:23], bytes.fromhex('00 00 00 03 01 00 04'))
        self.assertFalse(pending.activated)
        self.assertEqual(pending.profile_pub_key, backend.onion_service.profiles.active_profile_pub_key)
        self.assertTrue(pending.rx_hk.is_zero_key)
        self.assertTrue(pending.rx_mk.is_zero_key)

    def test_begin_uses_address_prefix_as_default_nick_without_file_export(self) -> None:
        """Support printable-only delivery and use the expected fallback nickname."""
        contact = create_contact('Bob')
        backend = Backend()
        with patch('src.backend.transmitter.key_exchanges.pre_shared_key.argon2_kdf',
                   return_value=b'K' * 32), \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_onion_addr'), \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_nick'):
            display = backend._begin_psk_contact_add(contact.onion_address, '   ', 'password', None)  # noqa: SLF001
        self.assertEqual(display.contact_nick, contact.onion_address[:5])
        self.assertEqual(display.file_path, '')
        self.assertNotEqual(display.printable_psk, '')

    def test_begin_checks_capacity_and_directory_before_generating_keys(self) -> None:
        """Reject new over-limit contacts and invalid export destinations early."""
        existing = create_contact()
        incoming = create_contact('Bob')
        backend  = Backend(existing)
        backend.settings.max_number_of_contacts = 1
        with patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_onion_addr'), \
                self.assertRaisesRegex(RuntimeError, 'only allow 1 addresses'):
            backend._begin_psk_contact_add(incoming.onion_address, 'Bob', 'password', None)  # noqa: SLF001

        backend = Backend(existing)
        with patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_onion_addr'), \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_nick'), \
                self.assertRaisesRegex(RuntimeError, 'Select a writable directory'):
            backend._begin_psk_contact_add(existing.onion_address, 'Alice', 'password', '/missing')  # noqa: SLF001
        self.assertIsNone(backend._pending_psk)

    def test_incompatible_psk_costs_fail_before_derivation(self) -> None:
        """Explain the relationship between memory and lanes before calling Argon2."""
        contact = create_contact('Bob')
        backend = Backend()
        backend.settings.psk_memory_cost = IntArgon2MemoryCost (1536)
        backend.settings.psk_parallelism = IntArgon2Parallelism(1024)
        with patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_onion_addr'), \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_nick'), \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.argon2_kdf') as derive, \
                self.assertRaisesRegex(RuntimeError, 'at least 8 KiB per lane'):
            backend._begin_psk_contact_add(contact.onion_address, 'Bob', 'password', None)
        derive.assert_not_called()
        self.assertIsNone(backend._pending_psk)

    def test_psk_derivation_failure_can_be_retried(self) -> None:
        """Report the derivation error and allow a fresh attempt."""
        contact = create_contact('Bob')
        backend = Backend()
        with patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_onion_addr'), \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.validate_nick'), \
                patch('src.backend.transmitter.key_exchanges.pre_shared_key.argon2_kdf',
                      side_effect=[HashingError('Memory allocation error'), b'K' * 32]):
            with self.assertRaisesRegex(RuntimeError, 'configured Argon2 costs'):
                backend._begin_psk_contact_add(contact.onion_address, 'Bob', 'password', None)
            self.assertIsNone(backend._pending_psk)
            display = backend._begin_psk_contact_add(contact.onion_address, 'Bob', 'password', None)
        self.assertTrue(display.printable_psk)

    def test_store_preserves_existing_export(self) -> None:
        """Refuse to overwrite previously exported PSK material."""
        backend = Backend()
        contact = create_contact('Bob')
        with TemporaryDirectory() as directory:
            file_path = Path(backend._store_psk_file(Path(directory), b'original', contact.onion_pub_key))
            with self.assertRaisesRegex(RuntimeError, 'PSK file already exists') as raised:
                backend._store_psk_file(Path(directory), b'replacement', contact.onion_pub_key)
            self.assertIsInstance(raised.exception.__cause__, FileExistsError)
            self.assertEqual(file_path.read_bytes(), b'original')

    def test_store_reports_permission_failure_and_serialization_is_exact(self) -> None:
        """Translate write denial and preserve the KDF parameter field order."""
        backend = Backend()
        contact = create_contact('Bob')
        with patch('builtins.open', side_effect=PermissionError), \
                self.assertRaisesRegex(RuntimeError, 'Did not have permission'):
            backend._store_psk_file(Path('/media'), b'data', contact.onion_pub_key)  # noqa: SLF001

        salt        = PSKArgon2Salt(b'S' * 16)
        time_cost   = IntArgon2TimeCost(1)
        memory_cost = IntArgon2MemoryCost(512 * 1024)
        parallelism = IntArgon2Parallelism(3)
        self.assertEqual(backend._serialize_psk_file(  # noqa: SLF001
            salt, time_cost, memory_cost, parallelism, b'ciphertext'),
            salt.salt_bytes + bytes.fromhex('00 00 00 01 02 00 03') + b'ciphertext')

    def test_serialize_psk_file_encodes_memory_index_and_lane_count(self) -> None:
        """Encode the four-byte time cost, one-byte memory index and lane count."""
        salt       = PSKArgon2Salt(b'S' * 16)
        time_cost  = IntArgon2TimeCost(2**32 - 1)
        ciphertext = b'C' * 48

        cases = ((128 * 1024,        1, 'ff ff ff ff 00 00 01'),
                 (1536 * 1024,     192, 'ff ff ff ff 05 00 c0'),
                 (1024 * 1024**2, 1024, 'ff ff ff ff 17 04 00'),
                 (2 * 1024**3,       1, 'ff ff ff ff 18 00 01'),
                 (2**32 - 1,      1024, 'ff ff ff ff 19 04 00'))
        for memory_cost, parallelism, packed_costs in cases:
            with self.subTest(memory_cost=memory_cost, parallelism=parallelism):
                exported = Backend._serialize_psk_file(salt, time_cost,
                                                       IntArgon2MemoryCost(memory_cost),
                                                       IntArgon2Parallelism(parallelism), ciphertext)
                self.assertEqual(exported, salt.salt_bytes + bytes.fromhex(packed_costs) + ciphertext)

    def test_serialize_psk_file_rejects_unrepresentable_costs(self) -> None:
        """Reject costs that would overflow the packed field or require rounding."""
        salt      = PSKArgon2Salt(b'S' * 16)
        time_cost = IntArgon2TimeCost(1)

        cases = ((1024,               1, 'not a supported preset'),
                 (2**32,              1, 'not a supported preset'),
                 (128 * 1024,         0, 'lane count is out of range'),
                 (128 * 1024,      1025, 'lane count is out of range'),
                 (128 * 1024 + 1,     1, 'not a supported preset'))
        for memory_cost, parallelism, message in cases:
            with self.subTest(memory_cost=memory_cost, parallelism=parallelism):
                with self.assertRaisesRegex(ValueError, message):
                    Backend._serialize_psk_file(salt, time_cost,
                                                IntArgon2MemoryCost(memory_cost),
                                                IntArgon2Parallelism(parallelism), b'C' * 48)


class TestPSKActivation(unittest.TestCase):
    """Test activation, resend, cancellation, and confirmation ordering."""

    def setUp(self) -> None:
        """Create one established PSK contact and pending replacement."""
        self.contact = create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP)
        self.backend = Backend(self.contact)
        self.pending = pending_psk(self.contact)
        self.backend._pending_psk = self.pending

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_relay_datagram')
    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_activation_resets_existing_psk_before_relay_and_new_keyset(self,
                                                                        queue_command: Mock,
                                                                        queue_relay: Mock,
                                                                        ) -> None:
        """Reset an imported Receiver keyset before publishing its replacement."""
        events: list[str] = []
        queue_command.side_effect = lambda *_args: events.append('command')
        queue_relay.side_effect   = lambda *_args: events.append('relay')

        self.backend.activate_pending_psk_contact_add()

        self.assertEqual(events, ['command', 'relay', 'command'])
        reset, replacement = (item.args[2] for item in queue_command.call_args_list)
        identity = (self.contact.profile_pub_key.public_bytes_raw
                    + self.contact.onion_pub_key.serialize())
        self.assertEqual(reset.raw_bytes,
                         SerializedCommand(RxCommand.KEY_EX_PSK_RESET, identity).raw_bytes)
        self.assertEqual(replacement.raw_bytes[:2], RxCommand.KEY_EX_PSK_TX)
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramRelayAddContact)
        self.backend.pending_keys.remove.assert_called_once_with(
            self.contact.onion_address, self.contact.profile_pub_key)
        self.assertTrue(self.pending.activated)

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_relay_datagram')
    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_activation_without_imported_psk_omits_reset_and_clears_matching_hybrid(self,
                                                                                    queue_command: Mock,
                                                                                    queue_relay: Mock,
                                                                                    ) -> None:
        """Activate first delivery while discarding stale public-key state."""
        self.contact.kex_status = KexStatus.PSK_NO_RX_PSK
        self.backend._pending_mlkem1024x448 = SimpleNamespace(pub_key_contact=self.contact.onion_pub_key)
        self.backend.activate_pending_psk_contact_add()
        self.assertEqual(queue_command.call_count, 1)
        self.assertEqual(queue_command.call_args.args[2].raw_bytes[:2], RxCommand.KEY_EX_PSK_TX)
        self.assertIsNone(self.backend._pending_mlkem1024x448)

        queue_command.reset_mock()
        queue_relay.reset_mock()
        self.backend.activate_pending_psk_contact_add()
        queue_command.assert_not_called()
        queue_relay.assert_not_called()

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_relay_datagram')
    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_activation_of_new_contact_and_non_psk_contact_does_not_reset(self,
                                                                          queue_command: Mock,
                                                                          queue_relay: Mock,
                                                                          ) -> None:
        """Reset Receiver only for a previously imported PSK keyset."""
        for existing in (None, create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU)):
            with self.subTest(existing=existing):
                backend = Backend(*(()) if existing is None else (existing,))
                backend._pending_psk = pending_psk(self.contact)
                backend.activate_pending_psk_contact_add()
                self.assertEqual(queue_command.call_count, 1)
                queue_command.reset_mock()
                queue_relay.reset_mock()

    def test_cancel_discards_only_matching_unactivated_material(self) -> None:
        """Preserve absent, activated, and differently addressed pending state."""
        other = create_contact('Bob')
        self.backend.cancel_pending_psk_contact_add(other.onion_address)
        self.assertIs(self.backend._pending_psk, self.pending)
        self.pending.activated = True
        self.backend.cancel_pending_psk_contact_add(self.contact.onion_address)
        self.assertIs(self.backend._pending_psk, self.pending)
        self.pending.activated = False
        self.backend.cancel_pending_psk_contact_add(' ' * 17 + self.contact.onion_address)
        self.assertIs(self.backend._pending_psk, self.pending)
        self.backend.cancel_pending_psk_contact_add(
            f' {self.contact.onion_address[:28]} {self.contact.onion_address[28:]} ')
        self.assertIsNone(self.backend._pending_psk)
        self.backend.cancel_pending_psk_contact_add(self.contact.onion_address)

    @patch.object(PreSharedKeyBackend, '_queue_pending_psk_contact_data')
    def test_resend_requires_activation_and_reuses_pending_keys(self, queue_data: Mock) -> None:
        """Reject premature resend and queue activated state without regeneration."""
        with self.assertRaisesRegex(RuntimeError, 'Export the PSK key material'):
            self.backend.resend_psk_contact_data()
        queue_data.assert_not_called()
        self.pending.activated = True
        self.backend.resend_psk_contact_data()
        queue_data.assert_called_once_with()

    def test_completion_requires_activation_and_matching_confirmation(self) -> None:
        """Leave contact and keys untouched until Receiver confirms the account."""
        with self.assertRaisesRegex(RuntimeError, 'Export the PSK key material'):
            self.backend.complete_psk_contact_add(str(self.pending.confirmation_code))
        self.pending.activated = True

        wrong_code = str(ConfirmationCode(b'B'))
        self.assertFalse(self.backend.complete_psk_contact_add(wrong_code))
        self.assertIsNone(self.backend.contact_list.added)
        self.assertTrue(self.backend.queues.key_store_mgmt.empty())

    def test_completion_commits_profile_contact_and_directional_keys(self) -> None:
        """Persist contact defaults and install the exact pending keyset."""
        self.pending.activated = True
        self.assertTrue(self.backend.complete_psk_contact_add(
            str(self.pending.confirmation_code)))

        fields = self.backend.contact_list.added
        self.assertEqual(fields[:2], (self.pending.pub_key_contact, self.pending.nick))
        self.assertIs(fields[4], KexStatus.PSK_NO_RX_PSK)
        self.assertEqual(fields[5:8], (True, False, True))
        self.assertEqual(fields[8], self.contact.profile_pub_key)
        self.assertEqual(self.backend.queues.key_store_mgmt.get_nowait(),
                         (KeyDBMgmt.INSERT_ROW, self.pending.pub_key_contact,
                          self.pending.tx_hk, self.pending.tx_mk,
                          self.pending.rx_hk, self.pending.rx_mk,
                          self.pending.profile_pub_key))
        self.assertIsNone(self.backend._pending_psk)

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_pending_data_serializes_profile_identity_keys_and_nick(self, queue_command: Mock) -> None:
        """Queue the outgoing keys and two all-zero receive fields to Receiver."""
        self.backend._queue_pending_psk_contact_data()  # noqa: SLF001
        command = queue_command.call_args.args[2]
        expected = (self.pending.profile_pub_key.public_bytes_raw
                    + self.pending.pub_key_contact.serialize()
                    + self.pending.tx_hk.raw_bytes
                    + self.pending.tx_mk.raw_bytes
                    + bytes(2 * KeyLength.SYMMETRIC_KEY)
                    + self.pending.nick.nick_bytes
                    + KexType.PSK_THUMB_DRIVE)
        self.assertEqual(command.raw_bytes,
                         SerializedCommand(RxCommand.KEY_EX_PSK_TX,
                                           expected + self.pending.confirmation_code.raw_bytes).raw_bytes)

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_resend_preserves_confirmation_code_and_pending_keys(self, queue_command: Mock) -> None:
        """Keep the typed Receiver code valid across automatic retransmissions."""
        self.pending.activated = True

        previous_code = self.pending.confirmation_code
        new_code      = ConfirmationCode(b'B')

        with patch.object(ConfirmationCode, 'generate', return_value=new_code) as generate:
            self.backend.resend_psk_contact_data()
            self.backend.resend_psk_contact_data()
        generate.assert_not_called()

        self.assertIs(self.backend._pending_psk, self.pending)
        self.assertEqual(self.pending.confirmation_code, previous_code)
        self.assertEqual(queue_command.call_count, 2)
        self.assertEqual(queue_command.call_args_list[0].args[2], queue_command.call_args_list[1].args[2])
        self.assertEqual(queue_command.call_args.args[2].raw_bytes[-1:], previous_code.raw_bytes)
        self.assertFalse(self.backend.complete_psk_contact_add(str(new_code)))
        self.assertIsNone(self.backend.contact_list.added)
        self.assertTrue(self.backend.queues.key_store_mgmt.empty())
        self.assertTrue(self.backend.complete_psk_contact_add(str(previous_code)))

    def test_pending_state_is_required_and_masking_blocks_state_changes(self) -> None:
        """Reject missing state and all Relay-visible continuation operations."""
        self.backend._pending_psk = None
        with self.assertRaisesRegex(RuntimeError, 'has not been started'):
            self.backend._require_pending_psk()  # noqa: SLF001
        self.backend._pending_psk = self.pending
        self.backend.settings.traffic_masking = True
        for operation in (self.backend.activate_pending_psk_contact_add,
                          self.backend.resend_psk_contact_data,
                          lambda: self.backend.complete_psk_contact_add('')):
            with self.subTest(operation=operation), self.assertRaisesRegex(
                    SoftError, 'disabled during traffic masking'):
                operation()


class TestReceiverPSKImport(unittest.TestCase):
    """Test Receiver import requests and user-relayed confirmation."""

    def setUp(self) -> None:
        """Create one profile-owned PSK contact."""
        self.contact = create_contact(kex_status=KexStatus.PSK_NO_RX_PSK)
        self.backend = Backend(self.contact)

        self.synchronize_keys = Mock()
        self.backend.synchronized_key_store = self.synchronize_keys
        self.key_store = self.synchronize_keys.return_value
        self.key_store.has_keyset.return_value = True

        self.identifier = MessageKeyUser(b'2' * 32).psk_identifier()
        self.key_store.get_psk_identifier.return_value = self.identifier

        self.code  = ConfirmationCode(b'C')
        code_patch = patch.object(ConfirmationCode, 'generate', return_value=self.code)
        self.addCleanup(code_patch.stop)
        self.generate_code = code_patch.start()

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_import_request_queues_exact_profile_contact_identity(self, queue_command: Mock) -> None:
        """Bind the import request to the profile, installed key, and fresh code."""
        message  = self.backend.queue_receiver_psk_import('Alice')
        command  = queue_command.call_args.args[2]
        expected = (self.contact.profile_pub_key.public_bytes_raw
                    + self.contact.onion_pub_key.serialize() + self.identifier + self.code.raw_bytes)
        self.assertEqual(command.raw_bytes,
                         SerializedCommand(RxCommand.KEY_EX_PSK_RX, expected).raw_bytes)
        self.assertEqual(message, 'PSK import command sent to Receiver for Alice.')
        self.synchronize_keys.assert_called_once_with()
        self.key_store.has_keyset.assert_called_once_with(
            self.contact.onion_pub_key, self.contact.profile_pub_key)
        self.key_store.get_psk_identifier.assert_called_once_with(
            self.contact.onion_pub_key, self.contact.profile_pub_key)
        self.generate_code.assert_called_once_with()
        self.assertEqual(self.backend._receiver_psk_import_codes,
                         {WindowUID.for_contact(self.contact): (self.identifier, self.code)})

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_import_waits_for_installed_keyset_without_queueing(self, queue_command: Mock) -> None:
        """Reject import until the sender has persisted the PSK keyset."""
        self.key_store.has_keyset.return_value = False
        with self.assertRaisesRegex(RuntimeError, 'Waiting for PSK key installation'):
            self.backend.queue_receiver_psk_import('Alice')

        queue_command.assert_not_called()
        self.generate_code.assert_not_called()
        self.key_store.get_psk_identifier.assert_not_called()
        self.assertEqual(self.backend._receiver_psk_import_codes, {})

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_import_rejects_public_key_contact_before_queueing(self, queue_command: Mock) -> None:
        """Allow import only for contacts whose active key type is PSK."""
        self.contact.kex_status = KexStatus.PUB_KEY_UNVERIFIED_TOFU
        with self.assertRaisesRegex(RuntimeError, 'current key was exchanged'):
            self.backend.queue_receiver_psk_import('Alice')
        queue_command.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, 'current key was exchanged'):
            self.backend.confirm_receiver_psk_import('Alice', '')

    def test_confirmation_rejects_wrong_code_without_persistence(self) -> None:
        """Do not promote trust when the Receiver code identifies another key."""
        self.backend.queue_receiver_psk_import('Alice')
        self.synchronize_keys.reset_mock()
        wrong_code = str(ConfirmationCode(b'B'))
        self.assertIsNone(self.backend.confirm_receiver_psk_import('Alice', wrong_code))
        self.assertIs(self.contact.kex_status, KexStatus.PSK_NO_RX_PSK)
        self.assertEqual(self.backend.contact_list.stores, 0)
        self.synchronize_keys.assert_not_called()
        self.assertIn(WindowUID.for_contact(self.contact), self.backend._receiver_psk_import_codes)

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_confirmation_promotes_matching_psk_and_persists(self, queue_command: Mock) -> None:
        """Record a valid Receiver import as non-safe-medium verification."""
        self.backend.queue_receiver_psk_import('Alice')
        queue_command.reset_mock()
        result = self.backend.confirm_receiver_psk_import('Alice', str(self.code))

        self.assertIs(result, self.contact)
        self.assertIs(self.contact.kex_status, KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM)
        self.assertEqual(self.backend.contact_list.stores, 1)
        self.assertEqual(self.synchronize_keys.call_count, 2)
        self.assertEqual(self.backend._receiver_psk_import_codes, {})
        window_uid = WindowUID.for_contact(self.contact)
        queue_command.assert_called_once_with(
            self.backend.settings, self.backend.queues,
            SerializedCommand(RxCommand.KEY_EX_CONFIRM, window_uid.raw_bytes))

        queue_command.reset_mock()
        self.assertIsNone(self.backend.confirm_receiver_psk_import('Alice', str(self.code)))
        self.assertEqual(self.backend.contact_list.stores, 1)
        queue_command.assert_not_called()

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_confirmation_without_import_request_leaves_contact_unchanged(self, queue_command: Mock) -> None:
        """Require a recorded request before accepting any Receiver code."""
        self.assertIsNone(self.backend.confirm_receiver_psk_import('Alice', str(self.code)))
        self.assertIs(self.contact.kex_status, KexStatus.PSK_NO_RX_PSK)
        self.assertEqual(self.backend.contact_list.stores, 0)
        self.synchronize_keys.assert_not_called()
        queue_command.assert_not_called()

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_confirmation_rejects_missing_or_replaced_keyset(self, queue_command: Mock) -> None:
        """Keep trust unchanged when the requested outgoing root key is no longer installed."""
        self.backend.queue_receiver_psk_import('Alice')
        queue_command.reset_mock()
        replacement_id = MessageKeyUser(b'5' * 32).psk_identifier()

        for has_keyset, identifier in ((False, self.identifier), (True, replacement_id)):
            with self.subTest(has_keyset=has_keyset, identifier=identifier):
                self.key_store.has_keyset.return_value         = has_keyset
                self.key_store.get_psk_identifier.return_value = identifier
                self.assertIsNone(self.backend.confirm_receiver_psk_import('Alice', str(self.code)))
                self.assertIs(self.contact.kex_status, KexStatus.PSK_NO_RX_PSK)
                self.assertEqual(self.backend.contact_list.stores, 0)
                self.assertIn(WindowUID.for_contact(self.contact), self.backend._receiver_psk_import_codes)
                queue_command.assert_not_called()

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_activated_replacement_blocks_confirmation_of_previous_import(self, queue_command: Mock) -> None:
        """Prevent promotion of the old keyset while its replacement awaits confirmation."""
        self.backend.queue_receiver_psk_import('Alice')
        self.backend._pending_psk = pending_psk(self.contact, activated=True)
        self.synchronize_keys.reset_mock()
        queue_command.reset_mock()

        self.assertIsNone(self.backend.confirm_receiver_psk_import('Alice', str(self.code)))
        self.assertIs(self.contact.kex_status, KexStatus.PSK_NO_RX_PSK)
        self.assertEqual(self.backend.contact_list.stores, 0)
        self.synchronize_keys.assert_not_called()
        queue_command.assert_not_called()

    @patch('src.backend.transmitter.key_exchanges.pre_shared_key.queue_command')
    def test_import_retries_preserve_code_until_the_installed_key_changes(self, queue_command: Mock) -> None:
        """Retain one code for retries and reject it after replacement of the outgoing root key."""
        new_code = ConfirmationCode(b'D')
        self.generate_code.side_effect = [self.code, new_code]
        self.backend.queue_receiver_psk_import('Alice')
        self.backend.queue_receiver_psk_import('Alice')
        self.assertEqual(queue_command.call_count, 2)
        self.generate_code.assert_called_once_with()
        self.assertEqual(queue_command.call_args_list[0].args[2], queue_command.call_args_list[1].args[2])
        self.assertEqual(queue_command.call_args.args[2].raw_bytes[-1:], self.code.raw_bytes)
        replacement_id = MessageKeyUser(b'5' * 32).psk_identifier()
        self.key_store.get_psk_identifier.return_value = replacement_id
        self.backend.queue_receiver_psk_import('Alice')
        self.assertEqual(queue_command.call_args.args[2].raw_bytes[-1:], new_code.raw_bytes)
        self.assertEqual(self.backend._receiver_psk_import_codes,
                         {WindowUID.for_contact(self.contact): (replacement_id, new_code)})

        self.assertIsNone(self.backend.confirm_receiver_psk_import('Alice', str(self.code)))
        self.assertEqual(self.backend.contact_list.stores, 0)
        self.assertIs(self.backend.confirm_receiver_psk_import('Alice', str(new_code)), self.contact)
        self.assertEqual(self.backend.contact_list.stores, 1)

    def test_import_and_confirmation_are_blocked_during_masking(self) -> None:
        """Reject import coordination before contact or queue mutation."""
        self.backend.settings.traffic_masking = True
        for operation in (lambda: self.backend.queue_receiver_psk_import('Alice'),
                          lambda: self.backend.confirm_receiver_psk_import('Alice', '')):
            with self.subTest(operation=operation), self.assertRaisesRegex(
                    SoftError, 'disabled during traffic masking'):
                operation()


if __name__ == '__main__':
    unittest.main()
