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
from src.common.types_custom import BoolContactIsBlocked
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from tests.unittests.datagrams.helpers import ALICE, BOB, CYPHERPUNKS, TIMESTAMP, WORK


class TestDatagramBlockContact(unittest.TestCase):
    """Verify profile-scoped blocking, the exact wire fields, and parser validation."""

    def test_exact_wire_format_and_round_trip_preserve_profile_contact_and_blocking(self) -> None:
        """Keep blocking and unblocking bound to their exact local and remote identities."""
        for profile in (WORK, CYPHERPUNKS):
            for contact in (ALICE, BOB):
                for blocked in (False, True):
                    with self.subTest(profile=profile, contact=contact, blocked=blocked):
                        payload  = profile.public_bytes_raw + contact.serialize() + (b'\x01' if blocked else b'\x00')
                        command  = DatagramBlockContact(profile, contact, BoolContactIsBlocked(blocked))
                        received = DatagramBlockContact(profile, contact, BoolContactIsBlocked(blocked), TIMESTAMP)
                        restored = DatagramBlockContact.from_txp_rep_bytes(TIMESTAMP, payload)

                        self.assertEqual(len(payload), 89)
                        self.assertEqual(command.to_txp_rep_bytes(),
                                         DatagramHeader.RELAY_COMMAND + RelayCommand.BLOCK_CONTACT + payload)
                        self.assertIs(command.profile_pub_key, profile)
                        self.assertIs(command.onion_pub_key, contact)
                        self.assertIs(command.is_blocked, blocked)
                        self.assertIs(type(restored), DatagramBlockContact)
                        self.assertIsInstance(restored.profile_pub_key, OnionPublicKeyProfile)
                        self.assertIsInstance(restored.onion_pub_key, OnionPublicKeyContact)
                        self.assertEqual(restored.profile_pub_key, profile)
                        self.assertEqual(restored.onion_pub_key, contact)
                        self.assertIs(restored.is_blocked, blocked)
                        self.assertIs(restored.ts, TIMESTAMP)
                        self.assertIs(received.ts, TIMESTAMP)
                        self.assertEqual(received.to_txp_rep_bytes(), command.to_txp_rep_bytes())
                        self.assertEqual(restored.to_txp_rep_bytes(), command.to_txp_rep_bytes())

    def test_constructor_rejects_wrong_identity_roles_boolean_and_timestamp_types(self) -> None:
        """Reject swapped identities and values that only look like boolean states."""
        invalid: tuple[tuple[object, object, object, object, str], ...] = (
            (ALICE, ALICE, True, None, 'profile_pub_key'),
            (WORK, WORK, True, None, 'onion_pub_key'),
            (WORK.public_bytes_raw, ALICE, True, None, 'profile_pub_key'),
            (WORK, ALICE.onion_address, True, None, 'onion_pub_key'),
            (None, ALICE, True, None, 'profile_pub_key'),
            (WORK, None, True, None, 'onion_pub_key'),
            (WORK, ALICE, 0, None, 'is_blocked'),
            (WORK, ALICE, 1, None, 'is_blocked'),
            (WORK, ALICE, 'True', None, 'is_blocked'),
            (WORK, ALICE, None, None, 'is_blocked'),
            (WORK, ALICE, True, 'today', 'timestamp'),
        )
        for profile, contact, blocked, timestamp, label in invalid:
            with self.subTest(label=label, value=(profile, contact, blocked, timestamp)):
                with self.assertRaisesRegex(ValidationError, label):
                    DatagramBlockContact(cast(OnionPublicKeyProfile, profile),
                                         cast(OnionPublicKeyContact, contact),
                                         cast(BoolContactIsBlocked, blocked),
                                         cast(O[datetime], timestamp))

    def test_parser_requires_exact_payload_length_and_bytes_type(self) -> None:
        """Reject missing blocking bytes, extra framing, encoded profile addresses, and non-bytes."""
        payload = WORK.public_bytes_raw + ALICE.serialize() + b'\x01'
        invalid: tuple[object, ...] = (
            b'', payload[:32], payload[:-1], payload + b'x',
            DatagramHeader.RELAY_COMMAND + RelayCommand.BLOCK_CONTACT + payload,
            WORK.serialize() + ALICE.serialize() + b'\x01',
            bytearray(payload), None,
        )
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaisesRegex(ValidationError, 'contact_blocking'):
                    DatagramBlockContact.from_txp_rep_bytes(TIMESTAMP, cast(bytes, malformed))

    def test_parser_rejects_boolean_bytes_other_than_zero_and_one(self) -> None:
        """Accept only binary zero and one, rather than general truthy or textual values."""
        identities = WORK.public_bytes_raw + ALICE.serialize()
        for blocked_byte in (b'\x02', b'\xff', b'0', b'1'):
            with self.subTest(blocked_byte=blocked_byte):
                with self.assertRaisesRegex(ValidationError, 'requires a boolean byte of 0x00 or 0x01'):
                    DatagramBlockContact.from_txp_rep_bytes(TIMESTAMP, identities + blocked_byte)

    def test_parser_translates_invalid_profile_and_contact_material_with_original_cause(self) -> None:
        """Retain decoding and validation failures behind the command's identity error."""
        invalid = (
            (bytes(32) + ALICE.serialize(), ValidationError),
            (WORK.public_bytes_raw + b'\xff' * 56, UnicodeDecodeError),
            (WORK.public_bytes_raw + b'a' * 56, CheckInputError),
            (WORK.public_bytes_raw + b'!' * 56, ValidationError),
            (WORK.public_bytes_raw + ALICE.onion_address.upper().encode('ascii'), ValidationError),
        )
        for identities, cause in invalid:
            with self.subTest(identities=identities):
                with self.assertRaisesRegex(ValidationError, 'invalid profile or contact identity') as raised:
                    DatagramBlockContact.from_txp_rep_bytes(TIMESTAMP, identities + b'\x01')
                self.assertIsInstance(raised.exception.__cause__, cause)

    def test_parser_rejects_invalid_receive_timestamp(self) -> None:
        """Require datetime receipt metadata even when all wire fields are valid."""
        payload = WORK.public_bytes_raw + ALICE.serialize() + b'\x00'

        invalid: tuple[object, ...] = (None, 0, 'today')
        for timestamp in invalid:
            with self.subTest(timestamp=timestamp):
                with self.assertRaisesRegex(ValidationError, 'timestamp'):
                    DatagramBlockContact.from_txp_rep_bytes(cast(datetime, timestamp), payload)


if __name__ == '__main__':
    unittest.main()
