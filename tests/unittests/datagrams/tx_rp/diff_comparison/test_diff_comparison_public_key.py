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

from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.tx_rp.diff_comparison.diff_comparison_public_key import DatagramRelayDiffComparisonPublicKey
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, WORK


class TestDatagramRelayDiffComparisonPublicKey(unittest.TestCase):
    """Test profile-scoped comparison material and its minimal parser contract."""

    def test_profiled_layout_preserves_contact_and_opaque_invalid_key(self) -> None:
        """Carry opaque comparison bytes within the owning profile."""
        invalid_key = b'opaque invalid key\x00\xff'
        payload     = WORK.public_bytes_raw + ALICE.serialize() + invalid_key
        datagram    = DatagramRelayDiffComparisonPublicKey(WORK, ALICE, invalid_key)
        restored    = DatagramRelayDiffComparisonPublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.RELAY_COMMAND + RelayCommand.CHECK_PUBLIC_KEY_INPUT + payload)
        self.assertIs(datagram.onion_pub_key_contact, ALICE)
        self.assertEqual(datagram.invalid_key, invalid_key)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertEqual(restored.onion_pub_key_contact, ALICE)
        self.assertEqual(restored.invalid_key, invalid_key)
        self.assertEqual(restored.profile_pub_key, WORK)

    def test_profiled_layout_preserves_profile_contact_and_key_bytes(self) -> None:
        """Parse the required profile key before the contact account."""
        invalid_key = b'x'
        payload     = WORK.public_bytes_raw + ALICE.serialize() + invalid_key
        datagram    = DatagramRelayDiffComparisonPublicKey(WORK, ALICE, invalid_key)
        restored    = DatagramRelayDiffComparisonPublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.RELAY_COMMAND + RelayCommand.CHECK_PUBLIC_KEY_INPUT + payload)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertEqual(restored.onion_pub_key_contact, ALICE)
        self.assertEqual(restored.invalid_key, invalid_key)

    def test_parser_requires_nonempty_key_material(self) -> None:
        """Reject unscoped payloads without at least one comparison byte."""
        for payload in (b'', ALICE.serialize(), WORK.public_bytes_raw + ALICE.serialize()):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramRelayDiffComparisonPublicKey.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_parser_rejects_an_incomplete_profile_prefix(self) -> None:
        """Reject truncated profile scope with a datagram validation error."""
        with self.assertRaises(ValidationError):
            DatagramRelayDiffComparisonPublicKey.from_txp_rep_bytes(TIMESTAMP, b'\x01')

    def test_parser_rejects_malformed_contact_address(self) -> None:
        """Expose invalid contact-account input at the delegated address validator."""
        with self.assertRaises(CheckInputError):
            DatagramRelayDiffComparisonPublicKey.from_txp_rep_bytes(TIMESTAMP, WORK.public_bytes_raw + b'a' * 56 + b'x')
