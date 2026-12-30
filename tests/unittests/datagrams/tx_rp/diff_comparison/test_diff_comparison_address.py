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
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address import DatagramRelayDiffComparisonAddress
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


def checksum_invalid_address() -> str:
    """Return an alphabet-valid account whose first character breaks its checksum."""
    valid       = ALICE.onion_address
    replacement = 'a' if valid[0] != 'a' else 'b'
    return replacement + valid[1:]


class TestDatagramRelayDiffComparisonAddress(unittest.TestCase):
    """Test scoped typo-comparison input and its deliberately invalid account."""

    def test_checksum_invalid_address_has_exact_wire_format_and_parses(self) -> None:
        """Preserve a plausible account requiring Relay-side comparison."""
        invalid_address = checksum_invalid_address()
        payload         = b''.join((WORK.public_bytes_raw, invalid_address.encode()))
        datagram        = DatagramRelayDiffComparisonAddress(WORK, invalid_address)
        restored        = DatagramRelayDiffComparisonAddress.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.RELAY_COMMAND + RelayCommand.CHECK_ACCOUNT_INPUT + payload)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertEqual(datagram.invalid_onion_address, invalid_address)
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertEqual(restored.invalid_onion_address, invalid_address)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_valid_structurally_invalid_and_wrong_type_addresses(self) -> None:
        """Accept checksum mistakes while rejecting unnecessary or malformed comparisons."""
        cases = (
            (ALICE.onion_address,           'did not require comparison'),
            ('A' + ALICE.onion_address[1:], 'invalid address shape'),
            ('short',                       'invalid address shape'),
            (unchecked(ALICE.serialize()),  'invalid address type'),
        )

        for address, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayDiffComparisonAddress(WORK, address)

    def test_constructor_rejects_wrong_profile_role_and_timestamp(self) -> None:
        """Require local profile scope and valid optional receive metadata."""
        invalid_address = checksum_invalid_address()

        with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile'):
            DatagramRelayDiffComparisonAddress(unchecked(ALICE), invalid_address)
        with self.assertRaisesRegex(ValidationError, 'invalid timestamp'):
            DatagramRelayDiffComparisonAddress(WORK, invalid_address, unchecked(0))

    def test_parser_rejects_length_profile_and_non_ascii_errors(self) -> None:
        """Reject incorrect framing and malformed wire fields."""
        invalid_address = checksum_invalid_address().encode()
        payload = b''.join((WORK.public_bytes_raw, invalid_address))

        for malformed in (b'', payload[:-1], payload + b'x'):
            with self.subTest(length=len(malformed)):
                with self.assertRaisesRegex(ValidationError, 'address_comparison'):
                    DatagramRelayDiffComparisonAddress.from_txp_rep_bytes(TIMESTAMP, malformed)
        with self.assertRaisesRegex(ValidationError, 'address_comparison'):
            DatagramRelayDiffComparisonAddress.from_txp_rep_bytes(
                TIMESTAMP, b'\x01' + WORK.public_bytes_raw + invalid_address)
        with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile'):
            DatagramRelayDiffComparisonAddress.from_txp_rep_bytes(
                TIMESTAMP, bytes(32) + invalid_address)
        with self.assertRaisesRegex(ValidationError, 'non-ASCII address'):
            DatagramRelayDiffComparisonAddress.from_txp_rep_bytes(
                TIMESTAMP, WORK.public_bytes_raw + b'\xff' * 56)
