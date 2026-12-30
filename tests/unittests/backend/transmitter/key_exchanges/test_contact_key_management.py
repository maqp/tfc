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

from queue import Queue
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

from src.backend.transmitter.key_exchanges.contact_key_management import ContactKeyManagementBackend
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.entities.contact import Contact
from src.common.exceptions import SoftError
from src.common.statics import CryptoVarLength, KexStatus, KexMethod, KeyDBMgmt
from tests.factories import create_contact


class Contacts:
    """Retain one real contact and record persistent writes."""

    def __init__(self, contact: Contact) -> None:
        self.contact = contact
        self.stores  = 0

    def get_list_of_contacts(self) -> list[Contact]:
        """Return the stored contact for selector resolution."""
        return [self.contact]

    def get_contact_by_address_or_nick(self, selector: str) -> Contact:
        """Resolve the stored contact by nickname or account."""
        if selector in (self.contact.nick.value, self.contact.onion_address):
            return self.contact
        raise KeyError(selector)

    def store_contacts(self) -> None:
        """Record one persistent write."""
        self.stores += 1


class Backend(ContactKeyManagementBackend):
    """Compose contact-key management with observable collaborators."""

    settings                        : Any
    queues                          : Any
    contact_list                    : Any
    pending_keys                    : Any
    window                          : Any
    onion_service                   : Any
    _pending_mlkem1024x448          : Any
    _pending_psk                    : Any
    begin_mlkem1024x448_contact_add : Any

    def __init__(self, contact: Contact) -> None:
        self.settings                        = SimpleNamespace(traffic_masking=False)
        self.queues                          = SimpleNamespace(key_store_mgmt=Queue())
        self.contact_list                    = Contacts(contact)
        self.pending_keys                    = Mock()
        self.window                          = SimpleNamespace(contact=contact)
        self.onion_service                   = SimpleNamespace(profiles=SimpleNamespace(active_profile_pub_key=contact.profile_pub_key))
        self._pending_mlkem1024x448          = SimpleNamespace(pub_key_contact=contact.onion_pub_key)
        self._pending_psk                    = SimpleNamespace(pub_key_contact=contact.onion_pub_key)
        self.begin_mlkem1024x448_contact_add = Mock(return_value=object())


class TestReplacementExchange(unittest.TestCase):
    """Test replacement preparation and pending-state cleanup."""

    def test_public_key_replacement_clears_established_key_state(self) -> None:
        """Delete the old keyset before starting a profile-bound replacement."""
        contact = create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING)
        contact.cached_x448_private_key = b'cached'
        backend  = Backend(contact)
        expected = backend.begin_mlkem1024x448_contact_add.return_value

        result = backend.start_new_mlkem1024x448_key_exchange(contact.onion_address)

        self.assertIs(result, expected)
        self.assertIsNone(contact.cached_x448_private_key)
        self.assertEqual(contact.tx_fingerprint.to_bytes(), bytes(CryptoVarLength.FINGERPRINT))
        self.assertEqual(contact.rx_fingerprint.to_bytes(), bytes(CryptoVarLength.FINGERPRINT))
        self.assertIs(contact.kex_status, KexStatus.PUB_KEY_PENDING)
        self.assertEqual(backend.contact_list.stores, 1)

        backend.pending_keys.remove.assert_called_once_with(contact.onion_address, contact.profile_pub_key)
        self.assertEqual(backend.queues.key_store_mgmt.get_nowait(),
                         (KeyDBMgmt.DELETE_ROW, contact.onion_pub_key, contact.profile_pub_key))
        self.assertIsNone(backend._pending_mlkem1024x448)
        self.assertIsNone(backend._pending_psk)
        self.assertIs(backend.window.contact, contact)
        backend.begin_mlkem1024x448_contact_add.assert_called_once_with(contact.onion_address,
                                                                        contact.nick.value,
                                                                        KexMethod.MLKEM1024_X448,
                                                                        is_new_key_exchange=False)

    def test_public_key_replacement_preserves_unrelated_pending_and_window_state(self) -> None:
        """Clear pending state only when it belongs to the replaced contact."""
        contact = create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        other   = create_contact('Bob')
        backend = Backend(contact)
        hybrid  = SimpleNamespace(pub_key_contact=other.onion_pub_key)
        psk     = SimpleNamespace(pub_key_contact=other.onion_pub_key)

        backend._pending_mlkem1024x448 = hybrid
        backend._pending_psk           = psk
        backend.window.contact         = other

        backend.start_new_mlkem1024x448_key_exchange('Alice')

        self.assertIs(backend._pending_mlkem1024x448, hybrid)
        self.assertIs(backend._pending_psk, psk)
        self.assertIs(backend.window.contact, other)

    def test_psk_replacement_returns_current_state_without_mutation(self) -> None:
        """Allow export preparation without discarding the established keyset."""
        contact = create_contact(kex_status=KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP)
        backend = Backend(contact)
        display = backend.start_new_psk_key_exchange(contact.onion_address)

        self.assertIs(display.kex_status, KexStatus.PSK_KEY_EXCHANGED_OVER_DEAD_DROP)
        self.assertTrue(display.uses_psk)
        self.assertTrue(display.psk_available)
        self.assertEqual(backend.contact_list.stores, 0)
        self.assertTrue(backend.queues.key_store_mgmt.empty())
        self.assertIsNotNone(backend._pending_psk)

    def test_replacements_are_blocked_during_traffic_masking(self) -> None:
        """Reject both replacement flows before changing contact state."""
        contact = create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        backend = Backend(contact)
        backend.settings.traffic_masking = True

        for operation in (lambda: backend.start_new_mlkem1024x448_key_exchange('Alice'),
                          lambda: backend.start_new_psk_key_exchange('Alice')):
            with self.subTest(operation=operation.__name__), self.assertRaisesRegex(
                    SoftError, 'disabled during traffic masking'):
                operation()
        self.assertIs(contact.kex_status, KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        self.assertEqual(backend.contact_list.stores, 0)


class TestTrustLevel(unittest.TestCase):
    """Test key-type-specific authentication levels."""

    def test_public_key_and_psk_trust_levels_are_persisted(self) -> None:
        """Map valid trust choices to the correct key-exchange status."""
        cases = ((KexStatus.PUB_KEY_UNVERIFIED_TOFU, TrustLevel.LEVEL_8,      KexStatus.PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL),
                 (KexStatus.PSK_NO_RX_PSK,           TrustLevel.FACE_TO_FACE, KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING))
        for initial, trust_level, expected in cases:
            with self.subTest(initial=initial):
                contact = create_contact(kex_status=initial)
                backend = Backend(contact)
                display = backend.set_contact_trust_level('Alice', trust_level)
                self.assertIs(contact.kex_status, expected)
                self.assertIs(display.kex_status, expected)
                self.assertEqual(backend.contact_list.stores, 1)
                self.assertIs(backend.window.contact, contact)

    def test_trust_change_requires_completed_public_key_exchange(self) -> None:
        """Reject authentication before public-key material is installed."""
        contact = create_contact(kex_status=KexStatus.PUB_KEY_PENDING)
        backend = Backend(contact)
        with self.assertRaisesRegex(RuntimeError, 'Complete key exchange'):
            backend.set_contact_trust_level('Alice', TrustLevel.TOFU)
        self.assertEqual(backend.contact_list.stores, 0)

    def test_trust_level_must_be_supported_by_the_contact_key_type(self) -> None:
        """Reject public-key-only trust levels for PSK contacts."""
        contact = create_contact(kex_status=KexStatus.PSK_NO_RX_PSK)
        backend = Backend(contact)
        with self.assertRaisesRegex(RuntimeError, 'Trust level 2 is not valid'):
            backend.set_contact_trust_level('Alice', TrustLevel.LEVEL_2)
        self.assertEqual(backend.contact_list.stores, 0)

    def test_trust_change_leaves_unrelated_selected_contact_unchanged(self) -> None:
        """Refresh the selected contact only when its public key matches."""
        contact = create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        other   = create_contact('Bob')
        backend = Backend(contact)
        backend.window.contact = other
        backend.set_contact_trust_level('Alice', TrustLevel.TOFU)
        self.assertIs(backend.window.contact, other)


if __name__ == '__main__':
    unittest.main()
