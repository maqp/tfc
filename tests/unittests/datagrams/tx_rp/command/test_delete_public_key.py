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

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


class TestDatagramRelayDeletePublicKey(unittest.TestCase):
    """Test the profile-scoped deletion layout, identity roles, and validation."""

    def test_layout_preserves_profile_scope(self) -> None:
        """Carry a raw profile key before the encoded contact account."""
        payload  = WORK.public_bytes_raw + ALICE.serialize()
        datagram = DatagramRelayDeletePublicKey(ALICE, WORK)
        restored = DatagramRelayDeletePublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.RELAY_COMMAND + RelayCommand.DELETE_PUBLIC_KEY + payload)
        self.assertIs(datagram.onion_pub_key_contact, ALICE)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertEqual(restored.onion_pub_key_contact, ALICE)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_wrong_roles_and_timestamp_type(self) -> None:
        """Validate the contact, profile, and receive timestamp domains."""
        cases = (
            (unchecked(WORK), WORK,             None,         'invalid contact public key'),
            (ALICE,           unchecked(ALICE), None,         'invalid OnionPublicKeyProfile'),
            (ALICE,           WORK,             unchecked(0), 'invalid timestamp'),
        )

        for contact_key, profile_key, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayDeletePublicKey(contact_key, profile_key, timestamp)

    def test_parser_rejects_outer_and_intermediate_invalid_lengths(self) -> None:
        """Accept only the 88-byte profile-scoped layout."""
        for payload in (b'', ALICE.serialize(), b'x' * 87, b'x' * 89):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramRelayDeletePublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_parser_rejects_old_prefix_and_malformed_identities(self) -> None:
        """Reject unsupported profile framing and malformed identities."""
        with self.assertRaisesRegex(ValidationError, 'public_key_deletion'):
            DatagramRelayDeletePublicKey.from_txp_rep_bytes(TIMESTAMP, b'\x01' + WORK.public_bytes_raw + ALICE.serialize())
        with self.assertRaises(ValidationError):
            DatagramRelayDeletePublicKey.from_txp_rep_bytes(TIMESTAMP, bytes(32) + ALICE.serialize())
        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramRelayDeletePublicKey.from_txp_rep_bytes(TIMESTAMP, WORK.public_bytes_raw + b'a' * 56)
