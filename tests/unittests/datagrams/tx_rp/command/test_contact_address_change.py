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
from src.datagrams.tx_rp.command.contact_address_change import DatagramRelayChangeContactAddress
from tests.unittests.datagrams.helpers import ALICE, BOB, CYPHERPUNKS, TIMESTAMP, WORK


class TestDatagramRelayChangeContactAddress(unittest.TestCase):
    """Protect profile ownership, replacement direction and public wire fields."""

    def test_wire_format_and_round_trip_keep_profile_old_and_new_address_order(self) -> None:
        """Retain the local owner and distinguish the retired and replacement accounts."""
        for profile, old, new in ((WORK, ALICE, BOB), (CYPHERPUNKS, ALICE, BOB), (WORK, BOB, ALICE)):
            with self.subTest(profile=profile, old=old, new=new):
                payload  = (profile.onion_address.encode('ascii')
                            + old.onion_address.encode('ascii')
                            + new.onion_address.encode('ascii'))
                datagram = DatagramRelayChangeContactAddress(profile, old, new)
                restored = DatagramRelayChangeContactAddress.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(len(payload), 168)
                self.assertEqual(datagram.to_txp_rep_bytes(), b'UUc' + payload)
                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 DatagramHeader.RELAY_COMMAND + RelayCommand.CHANGE_CONTACT_ACCOUNT + payload)
                self.assertIs(datagram.profile_pub_key, profile)
                self.assertIs(datagram.old_address, old)
                self.assertIs(datagram.new_address, new)
                self.assertIs(type(restored), DatagramRelayChangeContactAddress)
                self.assertIsInstance(restored.profile_pub_key, OnionPublicKeyProfile)
                self.assertIsInstance(restored.old_address, OnionPublicKeyContact)
                self.assertIsInstance(restored.new_address, OnionPublicKeyContact)
                self.assertEqual(restored.profile_pub_key, profile)
                self.assertEqual(restored.old_address, old)
                self.assertEqual(restored.new_address, new)
                self.assertIs(restored.ts, TIMESTAMP)
                self.assertEqual(restored.to_txp_rep_bytes(), datagram.to_txp_rep_bytes())

    def test_explicit_receive_timestamp_does_not_change_the_wire_command(self) -> None:
        """Keep local receipt metadata out of the exported account-change command."""
        datagram = DatagramRelayChangeContactAddress(WORK, ALICE, BOB, TIMESTAMP)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramRelayChangeContactAddress(WORK, ALICE, BOB).to_txp_rep_bytes())

    def test_constructor_rejects_wrong_identity_roles_and_timestamp_types(self) -> None:
        """Reject untyped accounts and profile keys in either remote-account field."""
        invalid: tuple[tuple[object, object, object, object, str], ...] = (
            (ALICE, ALICE, BOB, None, 'profile_pub_key'),
            (WORK, WORK, BOB, None, 'old_address'),
            (WORK, ALICE, WORK, None, 'new_address'),
            (None, ALICE, BOB, None, 'profile_pub_key'),
            (WORK, None, BOB, None, 'old_address'),
            (WORK, ALICE, None, None, 'new_address'),
            (WORK.onion_address, ALICE, BOB, None, 'profile_pub_key'),
            (WORK, ALICE.public_bytes_raw, BOB, None, 'old_address'),
            (WORK, ALICE, BOB.onion_address, None, 'new_address'),
            (WORK, ALICE, BOB, 'today', 'timestamp'),
        )
        for profile, old, new, timestamp, message in invalid:
            with self.subTest(profile=profile, old=old, new=new, timestamp=timestamp):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayChangeContactAddress(cast(OnionPublicKeyProfile, profile),
                                                      cast(OnionPublicKeyContact, old),
                                                      cast(OnionPublicKeyContact, new),
                                                      cast(O[datetime], timestamp))

    def test_constructor_and_parser_reject_profile_as_replacement_address(self) -> None:
        """Reject the owner's address even when wrapped in the correct contact type."""
        for profile in (WORK, CYPHERPUNKS):
            with self.subTest(profile=profile):
                own_address = OnionPublicKeyContact.from_onion_address(profile.onion_address)
                self.assertIsInstance(own_address, OnionPublicKeyContact)
                self.assertEqual(own_address.onion_address, profile.onion_address)

                with self.assertRaisesRegex(ValidationError, 'Address change requires a remote address'):
                    DatagramRelayChangeContactAddress(profile, ALICE, own_address)

                payload = (profile.onion_address.encode('ascii')
                           + ALICE.onion_address.encode('ascii')
                           + profile.onion_address.encode('ascii'))
                with self.assertRaisesRegex(ValidationError, 'Address change requires a remote address'):
                    DatagramRelayChangeContactAddress.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_parser_requires_exactly_three_encoded_addresses_in_a_bytes_payload(self) -> None:
        """Reject incomplete accounts, extra framing, raw keys and non-byte inputs."""
        payload = (WORK.onion_address.encode('ascii')
                   + ALICE.onion_address.encode('ascii')
                   + BOB.onion_address.encode('ascii'))
        invalid: tuple[object, ...] = (
            b'', payload[:56], payload[:112], payload[:-1], payload + b'x', b'UUc' + payload,
            WORK.public_bytes_raw + payload[56:],
            payload.decode('ascii'), bytearray(payload), None,
        )
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaisesRegex(ValidationError, 'contact_address_change'):
                    DatagramRelayChangeContactAddress.from_txp_rep_bytes(TIMESTAMP, cast(bytes, malformed))

    def test_parser_translates_invalid_addresses_in_each_identity_field(self) -> None:
        """Keep the original errors for invalid encoding, checksums, and address spelling."""
        profile = WORK.onion_address.encode('ascii')
        old     = ALICE.onion_address.encode('ascii')
        new     = BOB.onion_address.encode('ascii')
        invalid = ((b'\xff' * 56, UnicodeDecodeError),
                   (b'a' * 56, CheckInputError),
                   (b'!' * 56, ValidationError),
                   (ALICE.onion_address.upper().encode('ascii'), ValidationError))
        for address, cause in invalid:
            for field, payload in (('profile', address + old + new),
                                   ('old', profile + address + new),
                                   ('new', profile + old + address)):
                with self.subTest(field=field, address=address):
                    with self.assertRaisesRegex(ValidationError,
                                                'Address-change command.*invalid address') as raised:
                        DatagramRelayChangeContactAddress.from_txp_rep_bytes(TIMESTAMP, payload)
                    self.assertIsInstance(raised.exception.__cause__, cause)

    def test_parser_validates_receive_timestamp_after_decoding_valid_identities(self) -> None:
        """Reject invalid receipt metadata even when all three addresses are valid."""
        payload = (WORK.onion_address.encode('ascii')
                   + ALICE.onion_address.encode('ascii')
                   + BOB.onion_address.encode('ascii'))
        timestamp: object = 'today'
        with self.assertRaisesRegex(ValidationError, 'timestamp'):
            DatagramRelayChangeContactAddress.from_txp_rep_bytes(cast(datetime, timestamp), payload)


if __name__ == '__main__':
    unittest.main()
