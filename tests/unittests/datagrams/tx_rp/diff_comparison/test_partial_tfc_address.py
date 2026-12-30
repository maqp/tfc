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
from src.common.statics import DatagramHeader, FieldLength, RelayCommand
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


class TestDatagramRelayPartialTFCAddress(unittest.TestCase):
    """Test profile-scoped partial account input, framing, and validation."""

    def test_empty_partial_and_maximum_inputs_have_exact_wire_formats(self) -> None:
        """Preserve clearing input and every accepted lowercase base32 prefix."""
        partials: tuple[bytes, ...] = (b'', b'ab23', b'a' * FieldLength.ONION_ADDRESS)

        for partial in partials:
            with self.subTest(length=len(partial)):
                payload  = b''.join((WORK.public_bytes_raw, partial))
                datagram = DatagramRelayPartialTFCAddress(WORK, partial)
                restored = DatagramRelayPartialTFCAddress.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 DatagramHeader.RELAY_COMMAND + RelayCommand.PARTIAL_ACCOUNT_INPUT + payload)
                self.assertIs(datagram.profile_pub_key, WORK)
                self.assertEqual(datagram.partial_address, partial)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertEqual(restored.partial_address, partial)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_wrong_profile_input_type_and_timestamp(self) -> None:
        """Validate the profile role, byte input, and optional receive timestamp."""
        cases = (
            (unchecked(ALICE), b'abc',           None,         'invalid OnionPublicKeyProfile'),
            (WORK,             unchecked('abc'), None,         'partial_tfc_address'),
            (WORK,             b'abc',           unchecked(0), 'invalid timestamp'),
        )

        for profile_key, partial, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayPartialTFCAddress(profile_key, partial, timestamp)

    def test_constructor_rejects_invalid_alphabet_and_excess_length(self) -> None:
        """Accept only lowercase Onion base32 bytes within one address field."""
        for partial in (b'A', b'0', b'!', b'\xff', b'a' * (FieldLength.ONION_ADDRESS + 1)):
            with self.subTest(partial=partial[:8], length=len(partial)):
                with self.assertRaises(ValidationError):
                    DatagramRelayPartialTFCAddress(WORK, partial)

    def test_parser_rejects_bad_framing_and_profile_material(self) -> None:
        """Require the raw profile prefix before optional input bytes."""
        prefix: bytes = WORK.public_bytes_raw

        for payload in (b'', prefix[:-1], prefix + b'a' * (FieldLength.ONION_ADDRESS + 1)):
            with self.subTest(length=len(payload)):
                with self.assertRaisesRegex(ValidationError, 'partial_tfc_address'):
                    DatagramRelayPartialTFCAddress.from_txp_rep_bytes(TIMESTAMP, payload)
        with self.assertRaisesRegex(ValidationError, 'non-base32 characters'):
            DatagramRelayPartialTFCAddress.from_txp_rep_bytes(TIMESTAMP, b'\x01' + WORK.public_bytes_raw)
        with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile'):
            DatagramRelayPartialTFCAddress.from_txp_rep_bytes(TIMESTAMP, bytes(32))
