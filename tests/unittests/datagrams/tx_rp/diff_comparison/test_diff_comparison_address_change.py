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

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from tests.unittests.datagrams.helpers import ALICE, CYPHERPUNKS, TIMESTAMP, WORK


class TestDatagramRelayDiffComparisonAddressChange(unittest.TestCase):
    """Protect profile-scoped replacement-account input and its wire boundaries."""

    def test_empty_partial_and_complete_inputs_keep_exact_wire_format_and_profile(self) -> None:
        """Preserve clearing, unfinished input and full accounts regardless of checksum."""
        partials = (b'', b'a', b'ab23', b'abcdefghijklmnopqrstuvwxyz234567',
                    ALICE.onion_address[:55].encode('ascii'), ALICE.onion_address.encode('ascii'), b'a' * 56)
        for profile in (WORK, CYPHERPUNKS):
            for partial in partials:
                with self.subTest(profile=profile, partial=partial):
                    payload  = profile.public_bytes_raw + partial
                    datagram = DatagramRelayDiffComparisonAddressChange(profile, partial)
                    restored = DatagramRelayDiffComparisonAddressChange.from_txp_rep_bytes(TIMESTAMP, payload)

                    self.assertEqual(len(payload), 32 + len(partial))
                    self.assertEqual(datagram.to_txp_rep_bytes(), b'UUv' + payload)
                    self.assertEqual(datagram.to_txp_rep_bytes(),
                                     DatagramHeader.RELAY_COMMAND + RelayCommand.CHECK_ACCOUNT_CHANGE_INPUT + payload)
                    self.assertIs(datagram.profile_pub_key, profile)
                    self.assertEqual(datagram.partial_address, partial)
                    self.assertIs(type(restored), DatagramRelayDiffComparisonAddressChange)
                    self.assertIsInstance(restored.profile_pub_key, OnionPublicKeyProfile)
                    self.assertEqual(restored.profile_pub_key, profile)
                    self.assertEqual(restored.partial_address, partial)
                    self.assertIs(restored.ts, TIMESTAMP)
                    self.assertEqual(restored.to_txp_rep_bytes(), datagram.to_txp_rep_bytes())

    def test_explicit_receive_timestamp_does_not_change_the_wire_input(self) -> None:
        """Keep receipt metadata separate from the input exported to Relay."""
        datagram = DatagramRelayDiffComparisonAddressChange(WORK, b'ab23', TIMESTAMP)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramRelayDiffComparisonAddressChange(WORK, b'ab23').to_txp_rep_bytes())

    def test_constructor_rejects_wrong_profile_input_types_length_and_timestamp(self) -> None:
        """Require a local profile, at most 56 input bytes and valid receipt metadata."""
        invalid: tuple[tuple[object, object, object, str], ...] = (
            (ALICE, b'abc', None, 'invalid OnionPublicKeyProfile'),
            (None, b'abc', None, 'invalid OnionPublicKeyProfile'),
            (WORK.public_bytes_raw, b'abc', None, 'invalid OnionPublicKeyProfile'),
            (WORK, 'abc', None, 'address_change_input'),
            (WORK, bytearray(b'abc'), None, 'address_change_input'),
            (WORK, None, None, 'address_change_input'),
            (WORK, b'a' * 57, None, 'address_change_input'),
            (WORK, b'abc', 'today', 'invalid timestamp'),
            (WORK, b'abc', 0, 'invalid timestamp'),
        )
        for profile, partial, timestamp, message in invalid:
            with self.subTest(profile=profile, partial=partial, timestamp=timestamp):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayDiffComparisonAddressChange(cast(OnionPublicKeyProfile, profile),
                                                             cast(bytes, partial),
                                                             cast(O[datetime], timestamp))

    def test_constructor_and_parser_reject_non_base32_input(self) -> None:
        """Reject uppercase, punctuation, whitespace, invalid digits and non-ASCII bytes."""
        for partial in (b'A', b'0', b'1', b'8', b'9', b'=', b'.onion', b' ', b'\n', b'\x00', b'\xff', b'\xc3\xa4',
                        b'abA23', b'abc ', b'abc\xff'):
            with self.subTest(partial=partial):
                with self.assertRaisesRegex(ValidationError, 'non-base32 characters'):
                    DatagramRelayDiffComparisonAddressChange(WORK, partial)
                with self.assertRaisesRegex(ValidationError, 'non-base32 characters'):
                    DatagramRelayDiffComparisonAddressChange.from_txp_rep_bytes(
                        TIMESTAMP, WORK.public_bytes_raw + partial)

    def test_parser_requires_complete_profile_prefix_and_bounded_bytes_payload(self) -> None:
        """Reject truncated profile framing, overlong input and non-byte payloads."""
        prefix = WORK.public_bytes_raw
        invalid: tuple[object, ...] = (
            b'', b'\x01', prefix[:-1], prefix + b'a' * 57,
            prefix.decode('latin-1'), bytearray(prefix), None,
        )
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValidationError, 'address_change_input'):
                    DatagramRelayDiffComparisonAddressChange.from_txp_rep_bytes(TIMESTAMP, cast(bytes, payload))

    def test_parser_rejects_old_prefixes_and_still_framed_commands(self) -> None:
        """Reject old prefixes and commands whose headers were not removed."""
        prefix = WORK.public_bytes_raw
        for payload in (b'\x00' + WORK.public_bytes_raw,
                        b'\x01' + WORK.public_bytes_raw,
                        b'\x02' + WORK.public_bytes_raw + b'abc',
                        b'\xff' + WORK.public_bytes_raw,
                        b'UUv' + prefix):
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    DatagramRelayDiffComparisonAddressChange.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_parser_translates_invalid_profile_material_and_retains_the_cause(self) -> None:
        """Reject an all-zero profile key with the original validation error attached."""
        for partial in (b'', b'abc'):
            with self.subTest(partial=partial):
                with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile') as raised:
                    DatagramRelayDiffComparisonAddressChange.from_txp_rep_bytes(
                        TIMESTAMP, bytes(32) + partial)
                self.assertIsInstance(raised.exception.__cause__, ValidationError)
                self.assertIn('not be all zeroes', str(raised.exception.__cause__))

    def test_parser_rejects_invalid_receive_timestamp_with_valid_profile_and_input(self) -> None:
        """Validate receipt metadata after decoding an otherwise valid scoped input."""
        payload = WORK.public_bytes_raw + b'abc'
        timestamp: object = 'today'
        with self.assertRaisesRegex(ValidationError, 'invalid timestamp'):
            DatagramRelayDiffComparisonAddressChange.from_txp_rep_bytes(cast(datetime, timestamp), payload)


if __name__ == '__main__':
    unittest.main()
