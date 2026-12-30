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
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.datagrams.rp_rx.online_status_profile import (
    DatagramProfileOnlineStatus,
    PROFILE_STATUS_MAX_GENERATION,
    PROFILE_STATUS_MAX_REASON_CODE,
)
from tests.unittests.datagrams.helpers import TIMESTAMP, TIMESTAMP_BYTES, unchecked, WORK


class TestDatagramProfileOnlineStatus(unittest.TestCase):
    """Test profile status fields, bounds, framing, and directionality."""

    def test_status_properties_and_exact_wire_format(self) -> None:
        """Serialize a profile observation with distinguishable scalar fields."""
        generation = 0x0102030405060708
        datagram   = DatagramProfileOnlineStatus(WORK, False, generation, 0x7f, TIMESTAMP)

        expected = (DatagramHeader.PROFILE_STATUS
                    + TIMESTAMP_BYTES
                    + WORK.public_bytes_raw
                    + b'\x00'
                    + generation.to_bytes(8)
                    + b'\x7f')

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.PROFILE_STATUS)
        self.assertIs(datagram.profile_pub_key,  WORK)
        self.assertFalse(datagram.is_online)
        self.assertEqual(datagram.generation,  generation)
        self.assertEqual(datagram.reason_code, 0x7f)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_rep_rxp_bytes(), expected)

    def test_parser_preserves_boolean_and_numeric_boundaries(self) -> None:
        """Accept both status values and the minimum and maximum encoded integers."""
        cases = ((False, 0,                             0),
                 (True,  PROFILE_STATUS_MAX_GENERATION, PROFILE_STATUS_MAX_REASON_CODE))

        for online, generation, reason in cases:
            with self.subTest(online=online, generation=generation, reason=reason):
                payload = (WORK.public_bytes_raw
                           + bytes([online])
                           + generation.to_bytes(8)
                           + bytes([reason]))

                restored = DatagramProfileOnlineStatus.from_rep_rxp_bytes(TIMESTAMP, payload)

                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertIs(restored.is_online,          online)
                self.assertEqual(restored.generation,      generation)
                self.assertEqual(restored.reason_code,     reason)
                self.assertIs(restored.ts,                 TIMESTAMP)

    def test_constructor_rejects_invalid_fields_and_integer_boundaries(self) -> None:
        """Reject wrong roles, wrong field types, and values outside the wire format."""
        cases = ((unchecked(object()), True, 0, 0, TIMESTAMP, 'OnionPublicKeyProfile'),
                 (WORK, unchecked(1),   0, 0, TIMESTAMP, 'must be boolean'),
                 (WORK, True,          -1, 0, TIMESTAMP, 'generation'),
                 (WORK, True, PROFILE_STATUS_MAX_GENERATION + 1, 0, TIMESTAMP, 'generation'),
                 (WORK, True, unchecked(True), 0, TIMESTAMP, 'generation'),
                 (WORK, True, 0,          -1, TIMESTAMP, 'reason code'),
                 (WORK, True, 0, PROFILE_STATUS_MAX_REASON_CODE + 1, TIMESTAMP, 'reason code'),
                 (WORK, True, 0, unchecked(False), TIMESTAMP, 'reason code'),
                 (WORK, True, 0, 0, None, 'timestamp'))

        for profile_key, online, generation, reason, timestamp, message in cases:
            with self.subTest(message=message, generation=generation, reason=reason):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramProfileOnlineStatus(profile_key, online, generation, reason, timestamp)

    def test_parser_rejects_invalid_length_key_and_boolean(self) -> None:
        """Reject malformed fixed-width fields from the Relay link."""
        payload = WORK.public_bytes_raw + b'\x01' + (7).to_bytes(8) + b'\x05'
        cases = ((payload[:-1],                    'exactly'),
                 (payload + b'x',                  'exactly'),
                 (bytes(32) + payload[32:],        'all zeroes'),
                 (payload[:32] + b'\x02' + payload[33:], 'online byte'))

        for malformed, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramProfileOnlineStatus.from_rep_rxp_bytes(TIMESTAMP, malformed)

    def test_transmitter_to_relay_direction_is_unsupported(self) -> None:
        """Reject profile status traffic on the wrong transport direction."""
        datagram = DatagramProfileOnlineStatus(WORK, True, 1, timestamp=TIMESTAMP)

        with self.assertRaises(NotImplementedError):
            datagram.to_txp_rep_bytes()
        with self.assertRaises(NotImplementedError):
            DatagramProfileOnlineStatus.from_txp_rep_bytes(TIMESTAMP, b'')
