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

from typing import cast
from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.exceptions import ValidationError
from src.common.statics import FileReceptionMode, KexStatus, KexType
from src.common.types_custom import (
    BoolLogMessages,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntSelfDestructMsgTimer,
    IntOrderNo,
    IntOrderNoPinned,
)
from src.common.utils.encoding import bool_to_bytes, int_to_bytes, str_to_padded_bytes


PROFILE_KEY     = OnionServicePrivateKey(b'\x31' * 32)
REMOTE_KEY      = OnionServicePrivateKey(b'\x32' * 32)
PROFILE_PUB_KEY = OnionPublicKeyProfile.from_private_key(PROFILE_KEY)


def contact(kex_status      : KexStatus              = KexStatus.NONE,
            profile_pub_key : OnionPublicKeyProfile  = PROFILE_PUB_KEY,
            remote_key      : OnionServicePrivateKey = REMOTE_KEY,
            order_no        : IntOrderNo             = IntOrderNo(0),
            order_no_pinned : IntOrderNoPinned       = IntOrderNoPinned(0),
            kex_type        : KexType                = KexType.HYBRID,
            ) -> Contact:
    """Build a valid profile-scoped contact with deterministic key material."""
    return Contact(OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(remote_key.onion_pub_key.public_bytes_raw)),
                   Nick('Bob'), FingerprintUser(b'\x01' * 32), FingerprintContact(b'\x02' * 32),
                   kex_status, BoolLogMessages(True), FileReceptionMode.REJECT_AUTOMATICALLY, BoolShowNotifications(True),
                   profile_pub_key, IntSelfDestructMsgTimer(0), order_no, order_no_pinned, kex_type=kex_type)


class TestContact(unittest.TestCase):
    """Test contact identity, serialization, and key-exchange state."""

    def test_contact_exposes_owner_identity_and_constant_length_serialization(self) -> None:
        """Serialize all contact fields after exposing address and owner properties."""
        item = contact()
        expected = (item.onion_pub_key.serialize()
                    + item.tx_fingerprint.to_bytes()
                    + item.rx_fingerprint.to_bytes()
                    + bytes(KexStatus.NONE)
                    + b'\x00'
                    + bool_to_bytes(True)
                    + bool_to_bytes(False)
                    + bool_to_bytes(True)
                    + bool_to_bytes(False)
                    + bool_to_bytes(False)
                    + str_to_padded_bytes('Bob')
                    + bytes(24)
                    + b'\x01\x01\x01')

        self.assertEqual(item.onion_address, REMOTE_KEY.onion_addr)
        self.assertEqual(item.short_address, REMOTE_KEY.onion_addr[:5])
        self.assertEqual(item.serialize(), expected)
        self.assertEqual(len(expected), 1178)
        self.assertEqual(len(item.serialize_profiled()), 1302)
        self.assertEqual(item.serialize_profiled(), item.profile_pub_key.serialize() + item.serialize()
                         + bytes(32) + 2 * ConfirmationCodeMigration.ABSENT + bytes(32))

    def test_preview_serializes_as_the_fifth_preference_without_shifting_other_fields(self) -> None:
        """Store both preview values in their assigned byte with constant record lengths."""
        item = contact(order_no=IntOrderNo(257), order_no_pinned=IntOrderNoPinned(258))
        self.assertFalse(item.show_message_preview)
        for enabled, preview_byte in ((True, b'\x01'), (False, b'\x00')):
            with self.subTest(enabled=enabled):
                item.show_message_preview = BoolShowMessagePreview(enabled)
                serialized = item.serialize()
                self.assertEqual(serialized[122:127], b'\x01\x00\x01\x00' + preview_byte)
                self.assertEqual(serialized[127:-27], str_to_padded_bytes('Bob'))
                self.assertEqual(serialized[-27:-3], int_to_bytes(257) + int_to_bytes(258) + bytes(8))
                self.assertEqual(serialized[-3:], b'\x01\x01\x01')
                self.assertEqual(len(serialized), 1178)
                self.assertEqual(len(item.serialize_profiled()), 1302)
                self.assertEqual(item.serialize_profiled(), item.profile_pub_key.serialize() + serialized
                                 + bytes(32) + 2 * ConfirmationCodeMigration.ABSENT + bytes(32))

    def test_contact_identity_includes_remote_and_owning_profile_keys(self) -> None:
        """Keep one remote contact distinct between profiles and foreign values."""
        item          = contact()
        equal_item    = contact()
        other_owner   = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x33' * 32))
        other_profile = contact(profile_pub_key=other_owner)
        other_remote  = contact(remote_key=OnionServicePrivateKey(b'\x34' * 32))

        self.assertTrue(item == equal_item)
        self.assertFalse(item == other_profile)
        self.assertFalse(item == other_remote)
        self.assertFalse(item == item.onion_pub_key)

    def test_contact_caches_and_clears_ephemeral_x448_private_key(self) -> None:
        """Retain only the explicitly assigned in-memory key cache value."""
        item       = contact()
        cached_key = MagicMock(spec=X448PrivKey)

        self.assertIsNone(item.cached_x448_private_key)
        item.cached_x448_private_key = cached_key
        self.assertIs(item.cached_x448_private_key, cached_key)
        item.cached_x448_private_key = None
        self.assertIsNone(item.cached_x448_private_key)

    def test_key_exchange_statuses_control_psk_and_group_eligibility(self) -> None:
        """Verify representative trust and PSK statuses at eligibility boundaries."""
        cases = ((KexStatus.NONE,                                          False, False),
                 (KexStatus.PUB_KEY_PENDING,                               False, False),
                 (KexStatus.PUB_KEY_POSSIBLY_COMPROMISED,                  False, False),
                 (KexStatus.PUB_KEY_UNVERIFIED_TOFU,                       False, True),
                 (KexStatus.PSK_NO_RX_PSK,                                 True,  False),
                 (KexStatus.PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM,        True,  True),
                 (KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING, True,  True))

        for status, uses_psk, can_join_group in cases:
            with self.subTest(status=status):
                item = contact(status)
                self.assertEqual(item.uses_psk(), uses_psk)
                self.assertEqual(item.can_be_group_member, can_join_group)

    def test_constructor_rejects_contact_without_valid_profile_owner(self) -> None:
        """Reject contacts that lack the required profile-local namespace."""
        with self.assertRaises(ValidationError):
            contact(profile_pub_key=None)  # type: ignore[arg-type]

    def test_constructor_rejects_invalid_key_exchange_type(self) -> None:
        """Reject raw bytes and foreign values instead of accepting a key type."""
        for value in (bytes(KexType.HYBRID), None, 0):
            with self.subTest(value=value), self.assertRaisesRegex(ValidationError, 'invalid key-exchange type'):
                contact(kex_type=cast(KexType, value))

    def test_constructor_rejects_invalid_normal_and_pinned_order_numbers(self) -> None:
        """Reject negative, boolean, and non-integer positions in either section."""
        for value in (-1, True, False, 1.5, '1', None):
            for field_name in ('order', 'pinned order'):
                with self.subTest(field=field_name, value=value), \
                        self.assertRaisesRegex(ValidationError,
                                               f'^Contact {field_name} must be a non-negative integer\\.$'):
                    if field_name == 'order':
                        contact(order_no=cast(IntOrderNo, value))
                    else:
                        contact(order_no_pinned=cast(IntOrderNoPinned, value))

    def test_serialization_preserves_independent_normal_and_pinned_order_numbers(self) -> None:
        """Retain both positions in their respective fixed-width record fields."""
        item = contact(order_no=IntOrderNo(257), order_no_pinned=IntOrderNoPinned(258))
        self.assertEqual(item.order_no, 257)
        self.assertEqual(item.order_no_pinned, 258)
        self.assertEqual(item.serialize()[-27:-3], int_to_bytes(257) + int_to_bytes(258) + bytes(8))

    def test_address_replacement_retains_preferences_and_previous_identity_until_confirmation(self) -> None:
        """Replace routing identity while preserving trust, owner, and preferences."""
        item = contact()
        old  = item.onion_pub_key
        new  = contact(remote_key=OnionServicePrivateKey(b'\x34' * 32)).onion_pub_key
        self.assertIsNone(item.onion_pub_key_migration)
        with self.assertRaisesRegex(ValidationError, 'must differ'):
            item.retain_previous_address(old)
        original_fields = item.serialize()[56:]
        item.change_address(new)
        item.retain_previous_address(old)

        self.assertEqual(item.onion_pub_key, new)
        self.assertEqual(item.onion_address, new.onion_address)
        self.assertEqual(item.short_address, new.short_address)
        self.assertEqual(item.serialize()[56:], original_fields)
        self.assertEqual(item.serialize_profiled()[-32:], old.public_bytes_raw)
        self.assertEqual(item.onion_pub_key_migration, old)
        item.confirm_address_change()
        self.assertIsNone(item.onion_pub_key_migration)
        self.assertEqual(item.serialize_profiled()[-32:], bytes(32))

    def test_pending_migration_serializes_original_code_and_promotes_only_on_completion(self) -> None:
        """Retain the source owner until completion and then clear pending fields."""
        item        = contact()
        destination = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x33' * 32))
        code        = ConfirmationCodeMigration.from_hex('0ab')
        original    = item.serialize()
        self.assertIsNone(item.profile_pub_key_migration)
        self.assertIsNone(item.migration_confirmation_code)
        with self.assertRaisesRegex(ValidationError, 'no pending migration'):
            item.complete_migration()
        item.set_migration(destination, code)
        self.assertEqual(item.profile_pub_key, PROFILE_PUB_KEY)
        self.assertEqual(item.profile_pub_key_migration, destination)
        self.assertEqual(item.migration_confirmation_code, code)
        self.assertEqual(item.serialize_profiled(),
                         PROFILE_PUB_KEY.serialize() + original + destination.public_bytes_raw + code.raw_bytes + ConfirmationCodeMigration.ABSENT + bytes(32))
        item.complete_migration()
        self.assertEqual(item.profile_pub_key, destination)
        self.assertIsNone(item.profile_pub_key_migration)
        self.assertIsNone(item.migration_confirmation_code)
        self.assertEqual(item.serialize_profiled(), destination.serialize() + original + bytes(32)
                         + 2 * ConfirmationCodeMigration.ABSENT + bytes(32))

    def test_migration_clear_and_invalid_requests_preserve_stored_pending_state(self) -> None:
        """Reject invalid destinations and codes before changing either pending field."""
        item        = contact()
        destination = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x33' * 32))
        code        = ConfirmationCodeMigration.from_hex('0ab')
        item.set_migration(destination, code)
        cases = ((None, code),
                 (cast(OnionPublicKeyProfile, cast(object, item.onion_pub_key)), code),
                 (PROFILE_PUB_KEY, code),
                 (destination, None),
                 (destination, ConfirmationCode(b'')),
                 (destination, ConfirmationCode(b'\xab\xcd')))
        for profile, confirmation in cases:
            with self.subTest(profile=profile, confirmation=confirmation), self.assertRaises(ValidationError):
                item.set_migration(profile, confirmation)
            self.assertEqual(item.profile_pub_key_migration, destination)
            self.assertEqual(item.migration_confirmation_code, code)
        with self.assertRaisesRegex(ValidationError, 'invalid confirmation code'):
            item.set_migration(destination, cast(ConfirmationCodeMigration, cast(object, ConfirmationCode(None))))
        self.assertEqual(item.profile_pub_key_migration, destination)
        self.assertEqual(item.migration_confirmation_code, code)
        item.set_migration(None, None)
        self.assertIsNone(item.profile_pub_key_migration)
        self.assertIsNone(item.migration_confirmation_code)

    def test_receiver_stage_reserves_relay_code_and_rejects_using_it_twice(self) -> None:
        """Reserve the Relay code in storage and require a distinct active Receiver code."""
        item        = contact()
        destination = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x33' * 32))
        relay_code  = ConfirmationCodeMigration.from_hex('0ab')
        rx_code     = ConfirmationCodeMigration.from_hex('0cd')
        item.set_migration(destination, relay_code, rx_code)

        with self.assertRaisesRegex(ValidationError, 'Relay and Receiver must use different migration codes'):
            item.set_migration(destination, relay_code, relay_code)

        self.assertEqual(item.migration_confirmation_code, relay_code)
        self.assertEqual(item.receiver_migration_code, rx_code)
        self.assertEqual(item.serialize_profiled(), PROFILE_PUB_KEY.serialize() + item.serialize()
                         + destination.public_bytes_raw + b'\x10\xab' + b'\x00\xcd' + bytes(32))

    def test_serialization_rejects_inconsistent_pending_migration_state(self) -> None:
        """Fail closed if a pending destination loses its required confirmation code."""
        item        = contact()
        destination = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x33' * 32))
        item.set_migration(destination, ConfirmationCodeMigration.from_hex('0ab'))
        item.__dict__['_Contact__migration_confirmation_code'] = None
        with self.assertRaisesRegex(ValidationError, 'no confirmation code'):
            item.serialize_profiled()
