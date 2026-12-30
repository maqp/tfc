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

# noinspection PyProtectedMember
from src.backend.receiver.commands.profile_contact import (
    _parse_padded_nick,
    _validated_nick,
    parse_contact_address_change,
    parse_contact_migration,
    parse_pending_profile_contact,
    parse_profile_contact_identity,
    parse_profile_contact_keyset,
    parse_profile_contact_rename,
    ParsedPendingProfileContact,
    PROFILE_CONTACT_IDENTITY_LENGTH,
)
from src.backend.transmitter.commands.profile_contact import (
    serialize_pending_profile_contact,
    serialize_profile_contact_identity,
    serialize_profile_contact_keyset,
    serialize_profile_contact_rename,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.nick import Nick
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KexType, KeyLength
from src.datagrams.tx_rp.migration_request import MigrationRequestRecord
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


PROFILE = nick_to_profile_pub_key('Work')
CONTACT = nick_to_contact_pub_key('Alice')

TX_HEADER_KEY  = HeaderKeyUser(b'A' * 32)
TX_MESSAGE_KEY = MessageKeyUser(b'B' * 32)
RX_HEADER_KEY  = HeaderKeyContact(b'C' * 32)
RX_MESSAGE_KEY = MessageKeyContact(b'D' * 32)


class DecodedBytes(bytes):
    """Return controlled Unicode text while retaining exact byte framing."""

    decoded: str = ''

    def decode(self, encoding: str = 'utf-8', errors: str = 'strict') -> str:
        """Return the test-selected decoded representation."""
        _ = encoding, errors
        return self.decoded


class UnicodeFailureBytes(bytes):
    """Raise a Unicode error from an exactly framed byte field."""

    def decode(self, encoding: str = 'utf-8', errors: str = 'strict') -> str:
        """Model malformed encoded input at the decoder boundary."""
        _ = encoding, errors
        raise UnicodeDecodeError('utf-32', b'\xff', 0, 1, 'invalid')


class TestProfileContactIdentity(unittest.TestCase):
    """Test profile/contact identity framing."""

    def test_identity_parser_returns_exact_typed_profile_and_contact(self) -> None:
        """Preserve both identities without swapping their protocol roles."""
        payload = PROFILE.public_bytes_raw + CONTACT.serialize()
        self.assertEqual(parse_profile_contact_identity(payload), (PROFILE, CONTACT))
        self.assertEqual(len(payload), PROFILE_CONTACT_IDENTITY_LENGTH)

    def test_identity_rejects_wrong_length_profile_and_contact(self) -> None:
        """Reject malformed identity material before constructing command state."""
        valid = serialize_profile_contact_identity(PROFILE, CONTACT)
        cases = [valid[:-1], valid + b'\x00',
                 bytes(32) + valid[32:],
                 valid[:32] + b'!' * FieldLength.ONION_ADDRESS]
        for payload in cases:
            with self.subTest(length=len(payload)), self.assertRaises(ValidationError):
                parse_profile_contact_identity(payload)


class TestProfileContactNicknames(unittest.TestCase):
    """Test variable and fixed-width nickname validation."""

    def test_rename_decodes_utf8_and_returns_all_identity_fields(self) -> None:
        """Parse a printable nickname after its profile/contact prefix."""
        payload = serialize_profile_contact_rename(PROFILE, CONTACT, Nick('Alice Cooper'))
        self.assertEqual(parse_profile_contact_rename(payload), (PROFILE, CONTACT, Nick('Alice Cooper')))

    def test_rename_rejects_missing_or_invalid_nickname(self) -> None:
        """Reject malformed text without losing the profile-bound error boundary."""
        identity = serialize_profile_contact_identity(PROFILE, CONTACT)
        cases = [identity, identity + b'\xff', identity + b'\n',
                 identity + b'A' * CryptoVarLength.PADDING]
        for payload in cases:
            with self.subTest(length=len(payload)), self.assertRaises(ValidationError):
                parse_profile_contact_rename(payload)

    def test_pending_parser_returns_typed_value_with_valid_padding(self) -> None:
        """Decode the exact fixed-width Nick representation."""
        payload = serialize_pending_profile_contact(PROFILE, CONTACT, Nick('Alice'))
        parsed = parse_pending_profile_contact(payload)
        self.assertEqual(parsed, ParsedPendingProfileContact(PROFILE, CONTACT, Nick('Alice')))

    def test_padded_nick_rejects_length_unicode_empty_and_invalid_padding(self) -> None:
        """Reject wrong field lengths, invalid UTF-32, empty data, and bad padding."""
        with self.assertRaises(ValidationError):
            _parse_padded_nick(b'short')
        with self.assertRaisesRegex(ValidationError, 'invalid UTF-32'):
            _parse_padded_nick(UnicodeFailureBytes(b'X' * FieldLength.PADDED_UTF32_STR))

        decoded = DecodedBytes(b'X' * FieldLength.PADDED_UTF32_STR)
        for text, message in [('', 'data was empty'),
                              ('Alice\x00', 'invalid padding'),
                              ('Alice' + chr(20), 'invalid padding'),
                              ('Alice\x02x', 'invalid padding')]:
            with self.subTest(text=repr(text)), self.assertRaisesRegex(ValidationError, message):
                decoded.decoded = text
                _parse_padded_nick(decoded)

    def test_padded_nick_rejects_alternate_bytes_after_valid_decode(self) -> None:
        """Require the decoded nickname to reproduce the authenticated bytes exactly."""
        malformed = DecodedBytes(b'X' * FieldLength.PADDED_UTF32_STR)
        malformed.decoded = Nick('Alice').nick_bytes.decode('utf-32')
        with self.assertRaisesRegex(ValidationError, 'did not match the wire UTF-32 format'):
            _parse_padded_nick(malformed)

    def test_nick_validation_requires_nonempty_printable_text_within_size_limit(self) -> None:
        """Enforce nonempty printable text below the padded field capacity."""
        self.assertEqual(_validated_nick('Alice'), Nick('Alice'))
        for value in ('', 'A' * CryptoVarLength.PADDING, 'Alice\n'):
            with self.subTest(value=repr(value)), \
                    self.assertRaisesRegex(ValidationError, 'empty, too long, or non-printable'):
                _validated_nick(value)


class TestProfileContactKeyset(unittest.TestCase):
    """Test exact directional key roles and fixed-width key delivery."""

    def test_keyset_parser_preserves_order_types_identity_and_nick(self) -> None:
        """Parse each directional key into its distinct trusted domain type."""
        payload = serialize_profile_contact_keyset(
            PROFILE, CONTACT, TX_HEADER_KEY, TX_MESSAGE_KEY, RX_HEADER_KEY, RX_MESSAGE_KEY, Nick('Alice'))
        parsed = parse_profile_contact_keyset(payload)
        self.assertEqual(parsed.profile_pub_key, PROFILE)
        self.assertEqual(parsed.contact_pub_key, CONTACT)
        self.assertEqual(parsed.nick, Nick('Alice'))
        self.assertEqual((parsed.tx_header_key.raw_bytes, parsed.tx_message_key.raw_bytes,
                          parsed.rx_header_key.raw_bytes, parsed.rx_message_key.raw_bytes),
                         (TX_HEADER_KEY.raw_bytes, TX_MESSAGE_KEY.raw_bytes,
                          RX_HEADER_KEY.raw_bytes, RX_MESSAGE_KEY.raw_bytes))
        self.assertIsInstance(parsed.tx_header_key, HeaderKeyUser)
        self.assertIsInstance(parsed.tx_message_key, MessageKeyUser)
        self.assertIsInstance(parsed.rx_header_key, HeaderKeyContact)
        self.assertIsInstance(parsed.rx_message_key, MessageKeyContact)

    def test_keyset_rejects_wrong_framing_and_invalid_typed_key_material(self) -> None:
        """Reject truncation, surplus bytes, and all-zero key fields."""
        valid = serialize_profile_contact_keyset(
            PROFILE, CONTACT, TX_HEADER_KEY, TX_MESSAGE_KEY, RX_HEADER_KEY, RX_MESSAGE_KEY, Nick('Alice'))
        for payload in (valid[:-1], valid + b'\x00'):
            with self.subTest(length=len(payload)), self.assertRaises(ValidationError):
                parse_profile_contact_keyset(payload)
        invalid = bytearray(valid)
        start = PROFILE_CONTACT_IDENTITY_LENGTH
        invalid[start:start + 32] = bytes(32)
        with self.assertRaisesRegex(ValidationError, 'invalid keyset'):
            parse_profile_contact_keyset(bytes(invalid))

    def test_only_psk_setup_accepts_two_zero_receive_fields(self) -> None:
        """Keep the hybrid parser strict even when the payload declares a PSK exchange."""
        payload = serialize_profile_contact_keyset(
            PROFILE, CONTACT, TX_HEADER_KEY, TX_MESSAGE_KEY,
            HeaderKeyContact.generate_zero_key(), MessageKeyContact.generate_zero_key(), Nick('Alice'),
            kex_type=KexType.PSK_THUMB_DRIVE)

        parsed = parse_profile_contact_keyset(payload, allow_zero_receive_keys=True)
        self.assertTrue(parsed.rx_header_key.is_zero_key)
        self.assertTrue(parsed.rx_message_key.is_zero_key)
        with self.assertRaisesRegex(ValidationError, 'invalid keyset'):
            parse_profile_contact_keyset(payload)

    def test_psk_setup_rejects_individual_zero_key_fields(self) -> None:
        """Require both outgoing keys and reject a partial pair of placeholders."""
        valid = serialize_profile_contact_keyset(
            PROFILE, CONTACT, TX_HEADER_KEY, TX_MESSAGE_KEY, RX_HEADER_KEY, RX_MESSAGE_KEY, Nick('Alice'),
            kex_type=KexType.PSK_THUMB_DRIVE)
        for field in range(4):
            start   = PROFILE_CONTACT_IDENTITY_LENGTH + field * KeyLength.SYMMETRIC_KEY
            payload = valid[:start] + bytes(KeyLength.SYMMETRIC_KEY) + valid[start + KeyLength.SYMMETRIC_KEY:]
            with self.subTest(field=field), self.assertRaisesRegex(ValidationError, 'invalid keyset'):
                parse_profile_contact_keyset(payload, allow_zero_receive_keys=True)

    def test_keyset_rejects_unknown_key_exchange_type_with_chained_error(self) -> None:
        """Reject an unsupported exchange type after validating the identity and keys."""
        valid = serialize_profile_contact_keyset(
            PROFILE, CONTACT, TX_HEADER_KEY, TX_MESSAGE_KEY, RX_HEADER_KEY, RX_MESSAGE_KEY, Nick('Alice'))
        with self.assertRaisesRegex(ValidationError, 'invalid key-exchange type') as raised:
            parse_profile_contact_keyset(valid[:-1] + b'\xff')
        self.assertIsInstance(raised.exception.__cause__, ValueError)


class TestContactAddressChange(unittest.TestCase):
    """Test profile-scoped replacement accounts and their delivery confirmation codes."""

    def setUp(self) -> None:
        """Frame distinct profile, old account, new account, and code fields independently."""
        self.new_address = nick_to_contact_pub_key('New Alice')
        self.code        = ConfirmationCode.from_hex('ab')
        self.identity    = PROFILE.public_bytes_raw + CONTACT.serialize()
        self.payload     = self.identity + self.new_address.serialize() + self.code.raw_bytes

    def test_parser_preserves_identity_roles_and_every_code_byte(self) -> None:
        """Return exact typed identities and retain zero and maximum confirmation-code values."""
        for code_bytes in (b'\x00', self.code.raw_bytes, b'\xff'):
            with self.subTest(code=code_bytes.hex()):
                parsed = parse_contact_address_change(self.payload[:-1] + code_bytes)
                self.assertEqual(parsed, (PROFILE, CONTACT, self.new_address, ConfirmationCode(code_bytes)))
                self.assertIsInstance(parsed[0], OnionPublicKeyProfile)
                self.assertIsInstance(parsed[1], OnionPublicKeyContact)
                self.assertIsInstance(parsed[2], OnionPublicKeyContact)
                self.assertIsInstance(parsed[3], ConfirmationCode)
                self.assertEqual(parsed[3].raw_bytes, code_bytes)

    def test_same_remote_address_is_accepted_for_delivery_retry(self) -> None:
        """Allow a resend to acknowledge an already installed contact account."""
        payload = self.identity + CONTACT.serialize() + self.code.raw_bytes
        self.assertEqual(parse_contact_address_change(payload), (PROFILE, CONTACT, CONTACT, self.code))

    def test_parser_rejects_wrong_length_and_invalid_identity_prefix(self) -> None:
        """Require exact framing and a valid source identity before replacement."""
        cases = (b'', self.payload[:-1], self.payload + b'\x00',
                 bytes(32) + self.payload[32:],
                 self.payload[:32] + b'!' * FieldLength.ONION_ADDRESS + self.payload[PROFILE_CONTACT_IDENTITY_LENGTH:])
        for payload in cases:
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                parse_contact_address_change(payload)

    def test_invalid_new_address_is_translated_to_address_change_error(self) -> None:
        """Reject malformed ASCII, non-ASCII, and unexpected new address formats with chained errors."""
        for address in (b'!' * FieldLength.ONION_ADDRESS,
                        b'\xff' * FieldLength.ONION_ADDRESS,
                        self.new_address.serialize().upper()):
            with self.subTest(address=address):
                with self.assertRaisesRegex(ValidationError, 'invalid new address') as raised:
                    parse_contact_address_change(self.identity + address + self.code.raw_bytes)
                self.assertIsNotNone(raised.exception.__cause__)

    def test_own_profile_address_cannot_be_installed_as_remote_contact(self) -> None:
        """Reject a replacement account that names the local profile itself."""
        payload = self.identity + PROFILE.serialize() + self.code.raw_bytes
        with self.assertRaisesRegex(ValidationError, 'must identify a remote address'):
            parse_contact_address_change(payload)


class TestContactMigration(unittest.TestCase):
    """Test exactly one profile-bound contact move and its Receiver confirmation code."""

    def setUp(self) -> None:
        """Frame the three public accounts and code without using the Transmitter serializer."""
        self.destination = nick_to_profile_pub_key('Home')
        self.code        = ConfirmationCodeMigration.from_hex('0ab')
        self.addresses    = PROFILE.serialize() + self.destination.serialize() + CONTACT.serialize()
        self.payload     = self.addresses + self.code.raw_bytes

    def test_parser_preserves_source_destination_contact_and_code(self) -> None:
        """Keep each identity in its protocol role and preserve all valid code values."""
        for code_bytes in (b'\x00\x00', self.code.raw_bytes, b'\x0f\xff'):
            with self.subTest(code=code_bytes.hex()):
                migration, code = parse_contact_migration(self.addresses + code_bytes)
                self.assertEqual(migration, MigrationRequestRecord(PROFILE, self.destination, (CONTACT,)))
                self.assertIsInstance(migration.existing_profile, OnionPublicKeyProfile)
                self.assertIsInstance(migration.new_profile, OnionPublicKeyProfile)
                self.assertIsInstance(migration.contacts_to_migrate[0], OnionPublicKeyContact)
                self.assertEqual(code, ConfirmationCodeMigration(code_bytes))
                self.assertEqual(code.raw_bytes, code_bytes)

    def test_parser_rejects_wrong_length_and_missing_or_extra_contacts(self) -> None:
        """Require one complete contact account and exactly two trailing confirmation bytes."""
        cases = (b'', self.payload[:-1], self.payload + b'\x00',
                 PROFILE.serialize() + self.destination.serialize() + self.code.raw_bytes,
                 self.addresses + nick_to_contact_pub_key('Bob').serialize() + self.code.raw_bytes)
        for payload in cases:
            with self.subTest(length=len(payload)), self.assertRaises(ValidationError):
                parse_contact_migration(payload)

    def test_parser_rejects_invalid_addresses_in_every_identity_role(self) -> None:
        """Validate source, destination, and contact addresses independently of payload length."""
        address_length = FieldLength.ONION_ADDRESS
        for index in range(3):
            for address in (b'!' * address_length, b'\xff' * address_length):
                with self.subTest(field=index, address=address):
                    start = index * address_length
                    payload = self.payload[:start] + address + self.payload[start + address_length:]
                    with self.assertRaisesRegex(ValidationError, 'invalid Onion Address') as raised:
                        parse_contact_migration(payload)
                    self.assertIsNotNone(raised.exception.__cause__)

    def test_parser_rejects_migration_to_the_existing_profile(self) -> None:
        """Reject a self-move despite otherwise valid accounts and framing."""
        payload = PROFILE.serialize() + PROFILE.serialize() + CONTACT.serialize() + self.code.raw_bytes
        with self.assertRaisesRegex(ValidationError, 'different destination profile'):
            parse_contact_migration(payload)


if __name__ == '__main__':
    unittest.main()
