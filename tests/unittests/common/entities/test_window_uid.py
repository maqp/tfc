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

import hashlib
import unittest

from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.statics import CryptoVarLength, DomainSeparator, WinSelectHeader


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

PROFILE_KEY = OnionServicePrivateKey(b'\x71' * 32)
CONTACT_KEY = OnionServicePrivateKey(b'\x72' * 32)


def profile_key() -> OnionPublicKeyProfile:
    """Return a deterministic profile public key."""
    return OnionPublicKeyProfile.from_private_key(PROFILE_KEY)


def contact_key() -> OnionPublicKeyContact:
    """Return a deterministic contact public key."""
    return OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(CONTACT_KEY.onion_pub_key.public_bytes_raw))


class TestWindowUID(unittest.TestCase):
    """Test window identifier representation, derivation, and validation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Representation                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_system_messages_uses_the_reserved_window_identifier(self) -> None:
        """Reserve the documented constant bytes for system messages."""
        window_uid = WindowUID.system_messages()

        self.assertEqual(window_uid.raw_bytes, bytes(WinSelectHeader.SYSTEM_MESSAGES))
        self.assertEqual(str(window_uid), bytes(WinSelectHeader.SYSTEM_MESSAGES).hex())
        with self.assertRaises(AttributeError):
            setattr(window_uid, 'raw_bytes', b'other')

    def test_equality_inequality_and_hash_use_raw_identifier_bytes(self) -> None:
        """Use the raw UID bytes for equality, hashing, and collection membership."""
        window_uid       = WindowUID(b'uid')
        equal_window_uid = WindowUID(b'uid')
        other_window_uid = WindowUID(b'other')

        self.assertTrue(window_uid == equal_window_uid)
        self.assertFalse(window_uid == other_window_uid)
        self.assertFalse(window_uid == b'uid')
        self.assertFalse(window_uid != equal_window_uid)
        self.assertTrue(window_uid != other_window_uid)
        self.assertTrue(window_uid != b'uid')
        self.assertEqual(hash(window_uid), hash(b'uid'))
        self.assertEqual(len({window_uid, equal_window_uid, other_window_uid}), 2)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Derivation                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_contact_and_group_helpers_delegate_to_profile_scoped_derivation(self) -> None:
        """Use each domain object's profile key and local identifier exactly once."""
        profile  = profile_key()
        contact  = contact_key()
        group_id = GroupID(b'\x01\x02\x03\x04')

        contact_record = MagicMock(spec=Contact, profile_pub_key=profile, onion_pub_key=contact)
        group_record   = MagicMock(spec=Group, profile_pub_key=profile, group_id=group_id)

        self.assertEqual(WindowUID.for_contact(contact_record), WindowUID.for_profile_contact(profile, contact))
        self.assertEqual(WindowUID.for_group(group_record),     WindowUID.for_profile_group(profile, group_id))

    def test_profile_scoped_derivations_are_deterministic_and_domain_separated(self) -> None:
        """Produce fixed-size distinct identifiers for contact and group conversations."""
        profile  = profile_key()
        contact  = contact_key()
        group_id = GroupID(b'\x01\x02\x03\x04')

        contact_uid = WindowUID.for_profile_contact(profile, contact)
        group_uid   = WindowUID.for_profile_group(profile, group_id)
        expected_contact_uid = hashlib.blake2b(
            profile.public_bytes_raw + contact.public_bytes_raw,
            person      = bytes(DomainSeparator.PROFILE_WINDOW_UID),
            digest_size = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
        ).digest()
        expected_group_uid = hashlib.blake2b(
            profile.public_bytes_raw + group_id.raw_bytes,
            person      = bytes(DomainSeparator.PROFILE_GROUP_WINDOW_UID),
            digest_size = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
        ).digest()

        self.assertEqual(contact_uid,           WindowUID.for_profile_contact(profile, contact))
        self.assertEqual(contact_uid.raw_bytes, expected_contact_uid)
        self.assertEqual(group_uid,             WindowUID.for_profile_group(profile, group_id))
        self.assertEqual(group_uid.raw_bytes,   expected_group_uid)

        self.assertEqual(len(contact_uid.raw_bytes), CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
        self.assertEqual(len(group_uid.raw_bytes),   CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
        self.assertNotEqual(contact_uid, group_uid)

    def test_profile_scoped_derivations_reject_wrong_domain_objects(self) -> None:
        """Require role-specific public keys and group identifiers at the API boundary."""
        profile = profile_key()

        cases = ((WindowUID.for_profile_contact, (None,    contact_key()),                'Expected OnionPublicKeyProfile.'),
                 (WindowUID.for_profile_contact, (profile, profile),                      'Expected OnionPublicKeyContact.'),
                 (WindowUID.for_profile_group,   (None,    GroupID(b'\x01\x02\x03\x04')), 'Expected OnionPublicKeyProfile.'),
                 (WindowUID.for_profile_group,   (profile, b'\x01\x02\x03\x04'),          'Expected GroupID.'))
        for derive, args, message in cases:
            with self.subTest(message=message):
                with self.assertRaises(TypeError) as context:
                    derive(*args)  # type: ignore[arg-type]
                self.assertEqual(str(context.exception), message)
