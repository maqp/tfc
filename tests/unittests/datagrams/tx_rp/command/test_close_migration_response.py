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
from typing import cast, Optional as O

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from tests.unittests.datagrams.helpers import ALICE, BOB, CYPHERPUNKS, TIMESTAMP, WORK


class TestDatagramCloseMigrationResponse(unittest.TestCase):
    """Protect profile-bound response dismissal and strict command parsing."""

    def test_wire_format_and_round_trip_keep_the_original_profile_and_contact(self) -> None:
        """Retain both response identities under the response-close command header."""
        for profile, contact in ((WORK, ALICE), (CYPHERPUNKS, ALICE), (WORK, BOB)):
            with self.subTest(profile=profile, contact=contact):
                payload  = profile.onion_address.encode('ascii') + contact.onion_address.encode('ascii')
                datagram = DatagramCloseMigrationResponse(profile, contact)
                restored = DatagramCloseMigrationResponse.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(len(payload), 112)
                self.assertEqual(datagram.to_txp_rep_bytes(), b'UUm' + payload)
                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 DatagramHeader.RELAY_COMMAND + RelayCommand.CLOSE_MIGRATION_RESPONSE + payload)
                self.assertIs(datagram.profile_pub_key, profile)
                self.assertIs(datagram.contact_pub_key, contact)
                self.assertIs(type(restored), DatagramCloseMigrationResponse)
                self.assertIsInstance(restored.profile_pub_key, OnionPublicKeyProfile)
                self.assertIsInstance(restored.contact_pub_key, OnionPublicKeyContact)
                self.assertEqual(restored.profile_pub_key, profile)
                self.assertEqual(restored.contact_pub_key, contact)
                self.assertIs(restored.ts, TIMESTAMP)
                self.assertEqual(restored.to_txp_rep_bytes(), datagram.to_txp_rep_bytes())

    def test_explicit_receive_timestamp_does_not_change_the_wire_command(self) -> None:
        """Keep local receipt metadata out of the serialized dismissal command."""
        datagram = DatagramCloseMigrationResponse(WORK, ALICE, TIMESTAMP)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramCloseMigrationResponse(WORK, ALICE).to_txp_rep_bytes())

    def test_constructor_rejects_wrong_identity_roles_and_timestamp_types(self) -> None:
        """Reject swapped roles and untyped identities before constructing a command."""
        invalid: tuple[tuple[object, object, object, str], ...] = (
            (ALICE, ALICE, None, 'profile_pub_key'),
            (WORK, WORK, None, 'contact_pub_key'),
            (None, ALICE, None, 'profile_pub_key'),
            (WORK, None, None, 'contact_pub_key'),
            (WORK.onion_address, ALICE, None, 'profile_pub_key'),
            (WORK, ALICE.public_bytes_raw, None, 'contact_pub_key'),
            (WORK, ALICE, 'today', 'timestamp'),
        )
        for profile, contact, timestamp, message in invalid:
            with self.subTest(profile=profile, contact=contact, timestamp=timestamp):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramCloseMigrationResponse(cast(OnionPublicKeyProfile, profile),
                                                   cast(OnionPublicKeyContact, contact),
                                                   cast(O[datetime], timestamp))

    def test_parser_requires_exactly_two_encoded_addresses_in_a_bytes_payload(self) -> None:
        """Reject truncated, extended, raw-key and still-framed payloads."""
        payload = WORK.onion_address.encode('ascii') + ALICE.onion_address.encode('ascii')
        invalid: tuple[object, ...] = (
            b'', payload[:56], payload[:-1], payload + b'x', b'UUm' + payload,
            WORK.public_bytes_raw + ALICE.onion_address.encode('ascii'),
            payload.decode('ascii'), bytearray(payload), None,
        )
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaisesRegex(ValidationError, 'close_migration_response'):
                    DatagramCloseMigrationResponse.from_txp_rep_bytes(TIMESTAMP, cast(bytes, malformed))

    def test_parser_translates_invalid_addresses_in_either_identity_field(self) -> None:
        """Keep the original errors for invalid encoding, checksums, and address spelling."""
        profile = WORK.onion_address.encode('ascii')
        contact = ALICE.onion_address.encode('ascii')
        invalid = ((b'\xff' * 56, UnicodeDecodeError),
                   (b'a' * 56, CheckInputError),
                   (b'!' * 56, ValidationError),
                   (ALICE.onion_address.upper().encode('ascii'), ValidationError))
        for address, cause in invalid:
            for field, payload in (('profile', address + contact), ('contact', profile + address)):
                with self.subTest(field=field, address=address):
                    with self.assertRaisesRegex(ValidationError,
                                                'Migration response close command.*invalid address') as raised:
                        DatagramCloseMigrationResponse.from_txp_rep_bytes(TIMESTAMP, payload)
                    self.assertIsInstance(raised.exception.__cause__, cause)

    def test_parser_validates_receive_timestamp_after_decoding_valid_identities(self) -> None:
        """Reject invalid receipt metadata even when both wire identities are valid."""
        payload = WORK.onion_address.encode('ascii') + ALICE.onion_address.encode('ascii')
        timestamp: object = 'today'
        with self.assertRaisesRegex(ValidationError, 'timestamp'):
            DatagramCloseMigrationResponse.from_txp_rep_bytes(cast(datetime, timestamp), payload)


if __name__ == '__main__':
    unittest.main()
