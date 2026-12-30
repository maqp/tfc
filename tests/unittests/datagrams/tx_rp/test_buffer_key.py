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

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, KeyLength
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from tests.unittests.datagrams.helpers import TIMESTAMP, unchecked


class TestDatagramRelayBufferKey(unittest.TestCase):
    """Verify bootstrap wire bytes and key and timestamp validation."""

    def test_round_trip(self) -> None:
        """Preserve the exact key and receive timestamp through the unnumbered wire format."""
        key = BufferKey(b'B' * KeyLength.SYMMETRIC_KEY)
        datagram = DatagramRelayBufferKey(key)
        self.assertIs(datagram.buffer_key, key)
        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.RELAY_BUFFER_KEY + key.raw_bytes)
        restored = DatagramRelayBufferKey.from_txp_rep_bytes(TIMESTAMP, key.raw_bytes)
        self.assertEqual(restored.buffer_key.raw_bytes, key.raw_bytes)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_invalid_constructor_fields(self) -> None:
        """Reject raw keys and invalid receive timestamps."""
        key = BufferKey(b'B' * KeyLength.SYMMETRIC_KEY)
        with self.assertRaises(ValidationError):
            DatagramRelayBufferKey(unchecked(key.raw_bytes))
        with self.assertRaises(ValidationError):
            DatagramRelayBufferKey(key, unchecked('invalid'))

    def test_invalid_payload(self) -> None:
        """Require an exact symmetric-key payload at the wire boundary."""
        for payload in (b'', b'B' * (KeyLength.SYMMETRIC_KEY - 1), b'B' * (KeyLength.SYMMETRIC_KEY + 1)):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValidationError):
                    DatagramRelayBufferKey.from_txp_rep_bytes(TIMESTAMP, payload)
