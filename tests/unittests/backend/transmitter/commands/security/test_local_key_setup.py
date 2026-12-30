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

from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.security.local_key_setup import LocalKeyProtectionKeyDisplay, LocalKeySetupBackend, PendingLocalKeyExchange
from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.crypto.pt_ct import LocalKeySetCT
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import SoftError
from src.common.statics import CompoundFieldLength, RxCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey


def pending_exchange(code: ConfirmationCode) -> PendingLocalKeyExchange:
    """Pair a test confirmation with an encrypted candidate of the expected length."""
    datagram = DatagramReceiverLocalKey(LocalKeySetCT(b'E' * CompoundFieldLength.LOCAL_KEY_CT))
    return PendingLocalKeyExchange(code, datagram)


class Backend(LocalKeySetupBackend):
    """Compose local-key setup with deterministic collaborators."""

    settings      : Any
    queues        : Any
    local_key_db  : Any
    onion_service : Any

    def __init__(self) -> None:
        self.settings                    = SimpleNamespace(traffic_masking=False)
        self.queues                      = object()
        self.local_key_db                = Mock()
        self.onion_service               = SimpleNamespace(profiles=object())
        self._pending_local_key_exchange = None

        self._used_local_key_confirmation_codes: set[bytes] = set()


class TestLocalKeyState(unittest.TestCase):
    """Test immutable display state and pending-state boundaries."""

    def test_display_formatting_hides_the_protection_key(self) -> None:
        """Expose the key through its display field only."""
        key     = LocalKeyProtectionKey(b'K' * 32).to_base10()
        display = LocalKeyProtectionKeyDisplay(key)

        self.assertEqual(display.local_key_protection_key, key)
        self.assertEqual(str(display), 'LocalKeyProtectionKeyDisplay()')
        self.assertEqual(repr(display), 'LocalKeyProtectionKeyDisplay()')

    def test_state_values_and_pending_property(self) -> None:
        """Expose only the formatted key and whether confirmation is pending."""
        backend = Backend()
        code    = ConfirmationCode(b'C')
        self.assertEqual(LocalKeyProtectionKeyDisplay('key').local_key_protection_key, 'key')
        self.assertEqual(pending_exchange(code).confirmation_code, code)
        self.assertFalse(backend.has_pending_local_key)
        backend._pending_local_key_exchange = pending_exchange(code)
        self.assertTrue(backend.has_pending_local_key)

    def test_pending_state_is_required_for_confirmation_and_resend(self) -> None:
        """Reject out-of-sequence operations before key generation or mutation."""
        backend = Backend()
        for operation in (lambda: backend.resend_local_key(),
                          lambda: backend.replace_local_key(),
                          lambda: backend.validate_local_key_confirmation_code('00')):
            with self.subTest(operation=operation), \
                    self.assertRaisesRegex(RuntimeError, 'has not been started'):
                operation()
        backend.local_key_db.assert_not_called()


class TestLocalKeyExchange(unittest.TestCase):
    """Test generation, confirmation, commit ordering, and cancellation."""

    def test_begin_stages_encrypted_key_before_exposing_visual_key(self) -> None:
        """Queue the encrypted keyset and retain its exact confirmation code."""
        backend = Backend()
        local_key_protection_key = LocalKeyProtectionKey(b'K' * 32)

        code = ConfirmationCode(b'C')
        encrypted_keyset = LocalKeySetCT(b'E' * CompoundFieldLength.LOCAL_KEY_CT)
        backend.local_key_db.new_local_key.return_value = encrypted_keyset
        with patch('src.backend.transmitter.commands.security.local_key_setup.LocalKeyProtectionKey', return_value=local_key_protection_key), \
                patch('src.backend.transmitter.commands.security.local_key_setup.ConfirmationCode.generate', return_value=code), \
                patch('src.backend.transmitter.commands.security.local_key_setup.queue_relay_datagram') as queue:
            display = backend.begin_local_key_exchange()

        backend.local_key_db.new_local_key.assert_called_once_with(local_key_protection_key, code)
        datagram = queue.call_args.args[1]
        self.assertIsInstance(datagram, DatagramReceiverLocalKey)
        self.assertIs(datagram.local_key_ct, encrypted_keyset)
        self.assertEqual(display, LocalKeyProtectionKeyDisplay(local_key_protection_key.to_base10()))
        self.assertEqual(LocalKeyProtectionKey.from_base10(display.local_key_protection_key).raw_bytes,
                         local_key_protection_key.raw_bytes)
        self.assertEqual(backend._pending_local_key_exchange, PendingLocalKeyExchange(code, datagram))

    def test_begin_retries_codes_used_by_canceled_exchanges(self) -> None:
        """Reserve a fresh code so a canceled exchange cannot confirm its replacement."""
        backend  = Backend()
        old_code = ConfirmationCode(b'A')
        new_code = ConfirmationCode(b'B')
        backend._used_local_key_confirmation_codes.add(old_code.raw_bytes)
        backend._pending_local_key_exchange = pending_exchange(old_code)
        backend.cancel_local_key_exchange()
        backend.local_key_db.new_local_key.return_value = LocalKeySetCT(b'E' * CompoundFieldLength.LOCAL_KEY_CT)

        with patch('src.backend.transmitter.commands.security.local_key_setup.ConfirmationCode.generate',
                   side_effect=[old_code, old_code, new_code]) as generate, \
                patch('src.backend.transmitter.commands.security.local_key_setup.queue_relay_datagram') as queue:
            backend.begin_local_key_exchange()

        self.assertEqual(generate.call_count, 3)
        self.assertEqual(backend._used_local_key_confirmation_codes, {old_code.raw_bytes, new_code.raw_bytes})
        self.assertEqual(backend._pending_local_key_exchange,
                         PendingLocalKeyExchange(new_code, queue.call_args.args[1]))
        self.assertEqual(backend.local_key_db.new_local_key.call_args.args[1], new_code)
        self.assertFalse(backend.validate_local_key_confirmation_code(old_code.hr_code))
        self.assertTrue(backend.validate_local_key_confirmation_code(new_code.hr_code))
        queue.assert_called_once()

    def test_exhausted_codes_preserve_pending_exchange_without_generating_keys(self) -> None:
        """Reject a new exchange before touching the existing staged key or queues."""
        backend = Backend()
        pending = pending_exchange(ConfirmationCode(b'A'))
        backend._pending_local_key_exchange = pending
        backend._used_local_key_confirmation_codes = {bytes([value]) for value in range(256)}

        with patch('src.backend.transmitter.commands.security.local_key_setup.ConfirmationCode.generate') as generate, \
                patch('src.backend.transmitter.commands.security.local_key_setup.LocalKeyProtectionKey') as protection_key, \
                patch('src.backend.transmitter.commands.security.local_key_setup.queue_relay_datagram') as queue, \
                self.assertRaisesRegex(RuntimeError, 'All 256 local-key confirmation codes have been used'):
            backend.begin_local_key_exchange()

        self.assertIs(backend._pending_local_key_exchange, pending)
        self.assertEqual(len(backend._used_local_key_confirmation_codes), 256)
        backend.local_key_db.new_local_key.assert_not_called()
        generate.assert_not_called()
        protection_key.assert_not_called()
        queue.assert_not_called()

    def test_new_local_key_requires_pending_then_replaces_exchange(self) -> None:
        """Generate a fresh exchange only after an earlier exchange exists."""
        backend = Backend()
        backend._pending_local_key_exchange = pending_exchange(ConfirmationCode(b'A'))
        replacement = LocalKeyProtectionKeyDisplay('replacement')
        with patch.object(LocalKeySetupBackend, 'begin_local_key_exchange', return_value=replacement) as begin:
            self.assertIs(backend.replace_local_key(), replacement)
        begin.assert_called_once_with()

    def test_validation_compares_typed_confirmation_codes(self) -> None:
        """Accept the staged code and reject another well-formed code."""
        backend = Backend()
        code    = ConfirmationCode(b'A')
        backend._pending_local_key_exchange = pending_exchange(code)
        self.assertTrue(backend.validate_local_key_confirmation_code(code.raw_bytes.hex()))
        self.assertFalse(backend.validate_local_key_confirmation_code(ConfirmationCode(b'B').raw_bytes.hex()))

    def test_retries_repeat_only_the_current_ciphertext_and_switch_after_new_local_key(self) -> None:
        """Generate twice deliberately and repeat each candidate without changing its keys or code."""
        backend = Backend()
        codes = [ConfirmationCode(b'A'), ConfirmationCode(b'B')]
        protection_keys = [LocalKeyProtectionKey(b'K' * 32), LocalKeyProtectionKey(b'L' * 32)]
        ciphertexts = [LocalKeySetCT(bytes([value]) * CompoundFieldLength.LOCAL_KEY_CT) for value in (1, 2)]
        backend.local_key_db.new_local_key.side_effect = ciphertexts
        with patch('src.backend.transmitter.commands.security.local_key_setup.LocalKeyProtectionKey',
                   side_effect=protection_keys) as generate_key, \
                patch.object(ConfirmationCode, 'generate', side_effect=codes) as generate_code, \
                patch('src.backend.transmitter.commands.security.local_key_setup.queue_relay_datagram') as queue:
            first = backend.begin_local_key_exchange()
            backend.resend_local_key()
            backend.resend_local_key()
            second = backend.replace_local_key()
            backend.resend_local_key()
            backend.resend_local_key()
        datagrams = [item.args[1] for item in queue.call_args_list]
        self.assertEqual(len(datagrams), 6)
        for index in (1, 2):
            self.assertIs(datagrams[index], datagrams[0])
            self.assertIs(datagrams[index + 3], datagrams[3])
        self.assertIsNot(datagrams[0], datagrams[3])
        self.assertNotEqual(datagrams[0].to_txp_rep_bytes(), datagrams[3].to_txp_rep_bytes())
        self.assertIs(datagrams[0].local_key_ct, ciphertexts[0])
        self.assertIs(datagrams[3].local_key_ct, ciphertexts[1])
        self.assertEqual(first.local_key_protection_key, protection_keys[0].to_base10())
        self.assertEqual(second.local_key_protection_key, protection_keys[1].to_base10())
        self.assertEqual(generate_key.call_count, 2)
        self.assertEqual(generate_code.call_count, 2)
        self.assertEqual(backend.local_key_db.new_local_key.call_count, 2)
        self.assertFalse(backend.validate_local_key_confirmation_code(codes[0].hr_code))
        self.assertTrue(backend.validate_local_key_confirmation_code(codes[1].hr_code))

    def test_failed_replacement_revokes_the_old_candidate_before_keys_can_diverge(self) -> None:
        """Never confirm or automatically resend old ciphertext after replacing its staged keyset."""
        for failure in ('staging', 'queueing'):
            with self.subTest(failure=failure):
                backend = Backend()
                backend._pending_local_key_exchange = pending_exchange(ConfirmationCode(b'A'))
                backend.local_key_db.new_local_key.return_value = LocalKeySetCT(b'E' * CompoundFieldLength.LOCAL_KEY_CT)
                if failure == 'staging':
                    backend.local_key_db.new_local_key.side_effect = OSError('Staging failed')
                with patch('src.backend.transmitter.commands.security.local_key_setup.queue_relay_datagram',
                           side_effect=OSError('Queue failed') if failure == 'queueing' else None), \
                        self.assertRaises(OSError):
                    backend.replace_local_key()
                self.assertFalse(backend.has_pending_local_key)
                with self.assertRaisesRegex(RuntimeError, 'has not been started'):
                    backend.resend_local_key()
                with self.assertRaisesRegex(RuntimeError, 'has not been started'):
                    backend.validate_local_key_confirmation_code('41')

    def test_wrong_confirmation_has_no_persistent_or_queue_effect(self) -> None:
        """Preserve staged material when Receiver confirms another keyset."""
        backend = Backend()
        pending = pending_exchange(ConfirmationCode(b'A'))
        backend._pending_local_key_exchange = pending
        with patch('src.backend.transmitter.commands.security.local_key_setup.queue_command') as queue:
            self.assertFalse(backend.complete_local_key_exchange(ConfirmationCode(b'B').raw_bytes.hex()))
        self.assertIs(backend._pending_local_key_exchange, pending)
        backend.local_key_db.mark_local_key_as_delivered.assert_not_called()
        backend.local_key_db.export_local_keyset_to_sender_process.assert_not_called()
        queue.assert_not_called()

    def test_confirmed_exchange_queues_snapshot_only_for_first_local_key(self) -> None:
        """Synchronize key state and initialize profiles only for the first key."""
        for has_keyset in (False, True):
            with self.subTest(has_keyset=has_keyset):
                backend = Backend()
                code    = ConfirmationCode(b'A')
                backend.local_key_db.has_keyset = has_keyset
                backend._pending_local_key_exchange = pending_exchange(code)

                snapshot = Mock(raw_bytes=b'snapshot')
                events: list[Any] = []
                backend.local_key_db.mark_local_key_as_delivered.side_effect = lambda: events.append('promote')
                backend.local_key_db.export_local_keyset_to_sender_process.side_effect = lambda queues: events.append(('sender', queues))
                with patch('src.backend.transmitter.commands.security.local_key_setup.profile_snapshot_command', return_value=snapshot) as build_snapshot, \
                        patch('src.backend.transmitter.commands.security.local_key_setup.queue_command', side_effect=lambda _settings, _queues, command: events.append(command)):
                    self.assertTrue(backend.complete_local_key_exchange(code.raw_bytes.hex()))

                self.assertEqual(events[:2], ['promote', ('sender', backend.queues)])
                self.assertEqual(events[2].raw_bytes, bytes(RxCommand.LOCAL_KEY_RDY))
                if has_keyset:
                    self.assertEqual(len(events), 3)
                    build_snapshot.assert_not_called()
                else:
                    self.assertEqual(len(events), 4)
                    self.assertIs(events[3], snapshot)
                    build_snapshot.assert_called_once_with(backend.onion_service.profiles)
                self.assertIsNone(backend._pending_local_key_exchange)

    def test_cancel_discards_staged_key_and_confirmation(self) -> None:
        """Revoke both database material and its matching confirmation code."""
        backend = Backend()
        backend._pending_local_key_exchange = pending_exchange(ConfirmationCode(b'A'))
        backend.cancel_local_key_exchange()
        backend.local_key_db.discard_pending_local_key.assert_called_once_with()
        self.assertIsNone(backend._pending_local_key_exchange)

    def test_masking_rejects_generation_and_commit_before_side_effects(self) -> None:
        """Prevent local-key activity from revealing endpoint timing while masked."""
        backend = Backend()
        backend.settings.traffic_masking = True
        backend._pending_local_key_exchange = pending_exchange(ConfirmationCode(b'A'))
        for operation in (lambda: backend.begin_local_key_exchange(),
                          lambda: backend.replace_local_key(),
                          lambda: backend.resend_local_key(),
                          lambda: backend.complete_local_key_exchange(ConfirmationCode(b'A').raw_bytes.hex())):
            with self.subTest(operation=operation), self.assertRaisesRegex(SoftError, 'disabled during traffic masking'):
                operation()
        backend.local_key_db.new_local_key.assert_not_called()
        backend.local_key_db.mark_local_key_as_delivered.assert_not_called()


if __name__ == '__main__':
    unittest.main()
