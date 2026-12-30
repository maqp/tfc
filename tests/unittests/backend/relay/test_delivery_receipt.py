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

from base64 import b85encode

from src.backend.relay.delivery_receipt import (
    decode_delete_token,
    DELIVERY_CHECKSUM_SIZE,
    DELIVERY_NONCE_SIZE,
    DELIVERY_OVERHEAD,
    FIRST_DELETE_TOKEN,
    verify_delivery_response,
)
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import SoftError
from src.common.statics import DomainSeparator


class TestDeliveryReceipt(unittest.TestCase):
    """Test exact acknowledgement tokens and verification of complete wire deliveries."""

    def test_decode_accepts_exact_tokens_including_the_first_request(self) -> None:
        """Preserve every token byte and require lowercase hexadecimal text."""
        for token in (FIRST_DELETE_TOKEN, bytes(range(DELIVERY_CHECKSUM_SIZE)), b'\xff' * DELIVERY_CHECKSUM_SIZE):
            with self.subTest(token=token):
                self.assertEqual(decode_delete_token(token.hex()), token)

    def test_decode_rejects_wrong_lengths_invalid_hex_uppercase_and_spaces(self) -> None:
        """Reject ambiguous token encodings before they reach confirmation logic."""
        for encoded in ('', '00', '00' * (DELIVERY_CHECKSUM_SIZE + 1),
                        'gg' * DELIVERY_CHECKSUM_SIZE, 'AB' * DELIVERY_CHECKSUM_SIZE,
                        '00' * (DELIVERY_CHECKSUM_SIZE - 1) + '  '):
            with self.subTest(encoded=encoded), self.assertRaises(ValueError):
                decode_delete_token(encoded)

    def test_verify_returns_exact_packet_and_checksum_including_empty_deliveries(self) -> None:
        """Strip only the nonce and checksum after verifying the complete envelope."""
        for packet in (b'', b'packet\nsecond record\x00'):
            with self.subTest(packet=packet):
                nonce    = bytes(range(DELIVERY_NONCE_SIZE))
                checksum = blake2b(packet + nonce, person=DomainSeparator.RELAY_DELIVERY_CHECKSUM,
                                   digest_size=DELIVERY_CHECKSUM_SIZE)
                self.assertEqual(verify_delivery_response(packet + b85encode(nonce + checksum)), (packet, checksum))

    def test_verify_rejects_truncation_zero_checksum_and_corruption(self) -> None:
        """Reject partial or corrupted deliveries before exposing any packet bytes."""
        packet   = b'packet'
        nonce    = bytes(DELIVERY_NONCE_SIZE)
        checksum = blake2b(packet + nonce, person=DomainSeparator.RELAY_DELIVERY_CHECKSUM,
                           digest_size=DELIVERY_CHECKSUM_SIZE)
        trailer          = b85encode(nonce + checksum)
        corrupt_checksum = checksum[:-1] + bytes([checksum[-1] ^ 1])

        for received in (b'', bytes(DELIVERY_OVERHEAD - 1), packet + b85encode(nonce + FIRST_DELETE_TOKEN),
                         b'X' + packet[1:] + trailer, packet + b85encode(nonce + corrupt_checksum),
                         packet + trailer[:-1] + b' '):
            with self.subTest(received=received), self.assertRaises(SoftError) as raised:
                verify_delivery_response(received)
            self.assertFalse(raised.exception.output)


if __name__ == '__main__':
    unittest.main()
