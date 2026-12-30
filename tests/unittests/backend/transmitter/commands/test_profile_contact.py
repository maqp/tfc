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

from typing import Any

from src.backend.transmitter.commands.profile_contact import (
    serialize_contact_address_change,
    serialize_contact_migration,
    serialize_pending_profile_contact,
    serialize_profile_contact_identity,
    serialize_profile_contact_keyset,
    serialize_profile_contact_rename,
)
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.nick import Nick
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength
from src.datagrams.tx_rp.migration_request import MigrationRequestRecord
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Alice')

TX_HEADER_KEY  = HeaderKeyUser(    b'\x11' * 32)
TX_MESSAGE_KEY = MessageKeyUser(   b'\x12' * 32)
RX_HEADER_KEY  = HeaderKeyContact( b'\x13' * 32)
RX_MESSAGE_KEY = MessageKeyContact(b'\x14' * 32)

IDENTITY = PROFILE.public_bytes_raw + CONTACT.serialize()


def unchecked(value: object) -> Any:
    """Return a deliberately invalid boundary value without static narrowing."""
    return value


class ShortNick(Nick):
    """Expose malformed serialized nickname bytes from a valid domain type."""

    @property
    def nick_bytes(self) -> bytes:
        """Return a field shorter than the fixed-width nickname representation."""
        return b'Alice'


class UnencodableString(str):
    """Exercise UTF-8 encoding failure after the nickname passes validation."""

    def isprintable(self) -> bool:
        """Pass printable-text validation."""
        return True

    def encode(self, *args: object, **kwargs: object) -> bytes:
        """Raise the Unicode error translated by the command boundary."""
        raise UnicodeEncodeError('utf-8', self, 0, 1, 'invalid code point')


class TestProfileContactSerialization(unittest.TestCase):
    """Test exact contact command layouts and boundary validation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Serialization                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_identity_and_rename_have_exact_profile_scoped_layouts(self) -> None:
        """Prefix contact commands with the profile and contact identity."""
        self.assertEqual(serialize_profile_contact_identity(PROFILE, CONTACT), IDENTITY)
        self.assertEqual(serialize_profile_contact_rename(PROFILE, CONTACT, Nick('Alice Cooper')),
                         IDENTITY + b'Alice Cooper')

    def test_pending_contact_uses_the_fixed_width_nickname(self) -> None:
        """Append the padded nickname to the pending contact identity."""
        nick = Nick('Alice')

        self.assertEqual(serialize_pending_profile_contact(PROFILE, CONTACT, nick),
                         IDENTITY + nick.nick_bytes)

    def test_address_change_exports_exact_addresses_and_every_confirmation_byte(self) -> None:
        """Preserve the profile, old account, replacement account, and private code."""
        new_address = nick_to_contact_pub_key('New Alice')
        for raw_code in (b'\x00', b'\xab', b'\xff'):
            with self.subTest(raw_code=raw_code):
                self.assertEqual(serialize_contact_address_change(PROFILE, CONTACT, new_address,
                                                                   ConfirmationCode(raw_code)),
                                 IDENTITY + new_address.onion_address.encode('ascii') + raw_code)

    def test_address_change_rejects_wrong_roles_and_invalid_codes(self) -> None:
        """Validate all identity roles and require exactly one initialized code byte."""
        new_address = nick_to_contact_pub_key('New Alice')
        code        = ConfirmationCode(b'\xab')
        cases       = ((CONTACT, CONTACT, new_address, code),
                       (PROFILE, PROFILE, new_address, code),
                       (PROFILE, CONTACT, PROFILE, code),
                       (PROFILE, CONTACT, new_address, b'\xab'))
        for profile, old, new, confirmation in cases:
            with self.subTest(case=(profile, old, new, confirmation)), self.assertRaises(ValidationError):
                serialize_contact_address_change(unchecked(profile), unchecked(old), unchecked(new), unchecked(confirmation))

        for raw_code in (None, b'', b'\xab\xcd'):
            with self.subTest(raw_code=raw_code), self.assertRaises((ValidationError, ValueError)):
                serialize_contact_address_change(PROFILE, CONTACT, new_address, ConfirmationCode(raw_code))

    def test_migration_exports_one_contact_with_distinct_source_and_destination(self) -> None:
        """Serialize the public account addresses in role order followed by the private code."""
        destination = nick_to_profile_pub_key('Home')
        migration   = MigrationRequestRecord(PROFILE, destination, (CONTACT,))
        for raw_code in (b'\x00\x00', b'\x00\xab', b'\x0f\xff'):
            with self.subTest(raw_code=raw_code):
                self.assertEqual(serialize_contact_migration(migration, ConfirmationCodeMigration(raw_code)),
                                 PROFILE.onion_address.encode('ascii') + destination.onion_address.encode('ascii')
                                 + CONTACT.onion_address.encode('ascii') + raw_code)

    def test_migration_requires_exactly_one_contact_and_a_valid_code(self) -> None:
        """Reject multicast Receiver moves, wrong domain values, and malformed code bytes."""
        destination = nick_to_profile_pub_key('Home')
        migration   = MigrationRequestRecord(PROFILE, destination, (CONTACT,))
        for contacts in ((), (CONTACT, nick_to_contact_pub_key('Bob'))):
            with self.subTest(contacts=contacts), self.assertRaisesRegex(ValidationError, 'exactly one contact'):
                serialize_contact_migration(MigrationRequestRecord(PROFILE, destination, contacts), ConfirmationCodeMigration.from_hex('0ab'))

        with self.assertRaisesRegex(ValidationError, '^migration must be'):
            serialize_contact_migration(unchecked(b'migration'), ConfirmationCodeMigration.from_hex('0ab'))
        with self.assertRaisesRegex(ValidationError, '^confirmation_code must be'):
            serialize_contact_migration(migration, unchecked(b'\xab'))
        for raw_code in (None, b'', b'\xab\xcd'):
            with self.subTest(raw_code=raw_code), self.assertRaises((ValidationError, ValueError)):
                ConfirmationCodeMigration(unchecked(raw_code))

    def test_keyset_preserves_key_roles_and_nickname_order(self) -> None:
        """Serialize all four directional keys without swapping their roles."""
        nick = Nick('Alice')

        self.assertEqual(serialize_profile_contact_keyset(PROFILE,
                                                          CONTACT,
                                                          TX_HEADER_KEY,
                                                          TX_MESSAGE_KEY,
                                                          RX_HEADER_KEY,
                                                          RX_MESSAGE_KEY,
                                                          nick),
                         IDENTITY
                         + TX_HEADER_KEY.raw_bytes
                         + TX_MESSAGE_KEY.raw_bytes
                         + RX_HEADER_KEY.raw_bytes
                         + RX_MESSAGE_KEY.raw_bytes
                         + nick.nick_bytes
                         + b'\x00')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Invalid Inputs                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_identity_rejects_wrong_profile_and_contact_key_roles(self) -> None:
        """Reject valid key objects when they belong to the opposite identity role."""
        cases = ((CONTACT, PROFILE, 'profile_pub_key must be OnionPublicKeyProfile'),
                 (PROFILE, PROFILE, 'contact_pub_key must be OnionPublicKeyContact'))

        for profile, contact, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    serialize_profile_contact_identity(unchecked(profile), unchecked(contact))

    def test_keyset_rejects_each_swapped_key_role(self) -> None:
        """Keep directional header and message key types distinct at export."""
        valid = [TX_HEADER_KEY, TX_MESSAGE_KEY, RX_HEADER_KEY, RX_MESSAGE_KEY]
        labels = ('tx_header_key', 'tx_message_key', 'rx_header_key', 'rx_message_key')

        for index, label in enumerate(labels):
            invalid = valid.copy()
            invalid[index] = valid[(index + 1) % len(valid)]
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValidationError, f'^{label} must be'):
                    serialize_profile_contact_keyset(PROFILE, CONTACT, *invalid, Nick('Alice'))  # type: ignore[arg-type, call-arg]

    def test_nickname_rejects_wrong_type_and_invalid_text(self) -> None:
        """Require a non-empty printable nickname below the command-field limit."""
        with self.assertRaisesRegex(ValidationError, '^nick must be Nick, not str\\.$'):
            serialize_profile_contact_rename(PROFILE, CONTACT, unchecked('Alice'))

        invalid_nicks = (Nick(''), Nick('a' * CryptoVarLength.PADDING), Nick('Alice\n'))

        for nick in invalid_nicks:
            with self.subTest(nick=nick):
                with self.assertRaisesRegex(ValidationError, 'Contact nickname'):
                    serialize_profile_contact_rename(PROFILE, CONTACT, nick)

    def test_rename_translates_utf8_encoding_failure(self) -> None:
        """Report a stable validation error if a printable string cannot encode."""
        nick = Nick(UnencodableString('Alice'))

        with self.assertRaisesRegex(ValidationError, '^Contact nickname could not be encoded as UTF-8\\.$'):
            serialize_profile_contact_rename(PROFILE, CONTACT, nick)

    def test_fixed_width_commands_reject_malformed_nickname_serialization(self) -> None:
        """Reject malformed Nick implementations at both fixed-width boundaries."""
        nick = ShortNick('Alice')

        with self.assertRaisesRegex(ValidationError, '^Pending contact nickname had an invalid serialized length\\.$'):
            serialize_pending_profile_contact(PROFILE, CONTACT, nick)
        with self.assertRaisesRegex(ValidationError, '^Contact nickname had an invalid serialized length\\.$'):
            serialize_profile_contact_keyset(PROFILE,
                                             CONTACT,
                                             TX_HEADER_KEY,
                                             TX_MESSAGE_KEY,
                                             RX_HEADER_KEY,
                                             RX_MESSAGE_KEY,
                                             nick)
