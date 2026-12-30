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

import base64
import hashlib
import unittest

from src.common.crypto.psk_printable import (
    decode_printable_psk,
    encode_printable_psk,
    clean_printed_psk_text,
    PRINTABLE_PSK_CHECKSUM_SIZE,
    printable_psk_encoded_length,
    printable_psk_groups,
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Printable PSKs                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestPrintablePSK(unittest.TestCase):
    """Test the complete printable PSK encoding and validation boundary."""

    def test_encoding_matches_standard_base32_with_blake2b_checksum(self) -> None:
        """Append the specified checksum and emit unpadded uppercase Base32."""
        psk_data = b'printable pre-shared key'
        checksum = hashlib.blake2b(psk_data, digest_size=7).digest()
        expected = base64.b32encode(psk_data + checksum).decode().rstrip('=')

        encoded = encode_printable_psk(psk_data)

        self.assertEqual(encoded, expected)
        self.assertEqual(decode_printable_psk(encoded), psk_data)

    def test_decoder_accepts_human_grouping_whitespace_and_lowercase(self) -> None:
        """Remove grouping and accept lowercase letters before decoding."""
        psk_data = b'grouped secret'
        encoded  = encode_printable_psk(psk_data)
        grouped  = f'  {encoded[:5].lower()}-{encoded[5:10]}\n\t{encoded[10:].lower()}  '

        self.assertEqual(clean_printed_psk_text(grouped), encoded)
        self.assertEqual(decode_printable_psk(grouped),    psk_data)

    def test_printed_key_text_rejects_non_base32_characters(self) -> None:
        """Reject ambiguous digits, punctuation, and non-ASCII input."""
        for encoded in ('ABC10', 'ABC_DE', 'ABCÄDE'):
            with self.subTest(encoded=encoded):
                with self.assertRaisesRegex(ValueError, 'invalid Base32 characters'):
                    clean_printed_psk_text(encoded)

    def test_decoder_rejects_malformed_base32(self) -> None:
        """Translate low-level Base32 errors to the printable PSK error contract."""
        with self.assertRaisesRegex(ValueError, 'Invalid printed PSK encoding'):
            decode_printable_psk('A')

    def test_decoder_rejects_nonzero_unused_tail_bits(self) -> None:
        """Reject alternate spellings even when all payload and checksum bytes match."""
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
        # Cover every possible number of unused bits in the final Base32 character.
        for data_length, unused_bits in ((4, 2), (5, 4), (6, 1), (7, 3)):
            psk_data = bytes(range(data_length))
            encoded  = encode_printable_psk(psk_data)
            padding  = '=' * (-len(encoded) % 8)
            decoded  = base64.b32decode(encoded + padding)

            self.assertEqual(decode_printable_psk(encoded), psk_data)
            final_index = alphabet.index(encoded[-1])
            for tail_bits in range(1, 1 << unused_bits):
                with self.subTest(unused_bits=unused_bits, tail_bits=tail_bits):
                    malformed = encoded[:-1] + alphabet[final_index | tail_bits]
                    self.assertEqual(base64.b32decode(malformed + padding), decoded)
                    with self.assertRaisesRegex(ValueError, 'Invalid printed PSK encoding'):
                        decode_printable_psk(malformed)

    def test_decoder_rejects_changed_checksum_bits_with_zero_tail_padding(self) -> None:
        """Check the checksum even when the final Base32 character has valid padding bits."""
        psk_data = bytes(range(71))
        encoded  = encode_printable_psk(psk_data)
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

        # A complete printout leaves one unused bit. Flip a checksum bit beside it.
        final_index = alphabet.index(encoded[-1])
        malformed   = encoded[:-1] + alphabet[final_index ^ 2]
        decoded     = base64.b32decode(malformed + '=' * (-len(malformed) % 8))

        self.assertEqual(decoded[:-PRINTABLE_PSK_CHECKSUM_SIZE], psk_data)
        self.assertEqual(base64.b32encode(decoded).decode().rstrip('='), malformed)
        with self.assertRaisesRegex(ValueError, 'Invalid printed PSK checksum'):
            decode_printable_psk(malformed)

    def test_decoder_rejects_data_without_a_payload(self) -> None:
        """Require decoded data in addition to the fixed-size checksum field."""
        checksum_only = base64.b32encode(bytes(PRINTABLE_PSK_CHECKSUM_SIZE)).decode().rstrip('=')

        with self.assertRaisesRegex(ValueError, r'Invalid printed PSK\.$'):
            decode_printable_psk(checksum_only)

    def test_decoder_rejects_a_mismatched_checksum(self) -> None:
        """Authenticate the entire decoded PSK payload before returning it."""
        malformed = base64.b32encode(b'payload' + bytes(PRINTABLE_PSK_CHECKSUM_SIZE)).decode().rstrip('=')

        with self.assertRaisesRegex(ValueError, 'Invalid printed PSK checksum'):
            decode_printable_psk(malformed)

    def test_encoded_length_matches_every_short_encoded_value(self) -> None:
        """Calculate the exact unpadded Base32 size, including checksum bytes."""
        for data_length in range(1, 33):
            with self.subTest(data_length=data_length):
                encoded = encode_printable_psk(bytes(range(data_length)))
                self.assertEqual(printable_psk_encoded_length(data_length), len(encoded))

    def test_groups_have_stable_identifiers_and_preserve_a_partial_tail(self) -> None:
        """Label five-character display groups without discarding final characters."""
        groups = printable_psk_groups('ABCDEFGHIJKLMNOP')

        self.assertEqual(groups, [('AA', 'ABCDE'), ('AB', 'FGHIJ'),
                                  ('AC', 'KLMNO'), ('AD', 'P')])
        self.assertEqual(printable_psk_groups(''), [])

    def test_group_identifiers_cover_the_full_two_letter_namespace(self) -> None:
        """Map boundary indexes and reject values outside AA through ZZ."""
        groups = printable_psk_groups('A' * (26 * 26 * 5))

        self.assertEqual(groups[0][0],  'AA')
        self.assertEqual(groups[25][0], 'AZ')
        self.assertEqual(groups[26][0], 'BA')
        self.assertEqual(groups[-1][0], 'ZZ')

        with self.assertRaisesRegex(ValueError, 'index is out of range'):
            printable_psk_groups('A' * (26 * 26 * 5 + 1))


if __name__ == '__main__':
    unittest.main()
