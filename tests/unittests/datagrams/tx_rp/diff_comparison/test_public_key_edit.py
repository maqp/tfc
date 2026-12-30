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
from src.common.statics import CryptoVarLength, DatagramHeader, PublicKeyEncoding, RelayCommand
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from tests.unittests.datagrams.helpers import TIMESTAMP, unchecked


class TestDatagramRelayPublicKeyEdit(unittest.TestCase):
    """Verify compact edit framing, identity prefixes, and bounded replacements."""

    def test_wire_round_trip_preserves_each_encoding_and_absolute_offset(self) -> None:
        """Preserve case, spaces, identities, and receive metadata on the wire."""
        for encoding, text in ((PublicKeyEncoding.BASE32, b'AbZ27 '), (PublicKeyEncoding.BASE58, b'1Az9 ')):
            with self.subTest(encoding=encoding):
                payload  = b'p' * 16 + b'c' * 16 + encoding + (257).to_bytes(2) + text
                edit     = DatagramRelayPublicKeyEdit(b'p' * 16, b'c' * 16, bytes(encoding), 257, text)
                restored = DatagramRelayPublicKeyEdit.from_txp_rep_bytes(TIMESTAMP, payload)
                self.assertEqual(edit.to_txp_rep_bytes(),
                                 DatagramHeader.RELAY_COMMAND + RelayCommand.PUBLIC_KEY_EDIT + payload)
                self.assertEqual(restored.profile_prefix, b'p' * 16)
                self.assertEqual(restored.contact_prefix, b'c' * 16)
                self.assertIs(restored.encoding, encoding)
                self.assertEqual(restored.offset, 257)
                self.assertEqual(restored.text, text)
                self.assertIs(restored.ts, TIMESTAMP)
                self.assertEqual(restored.to_txp_rep_bytes(), edit.to_txp_rep_bytes())

    def test_replacement_range_accepts_both_encoding_boundaries(self) -> None:
        """Allow a full replacement or the last character of either encoded key."""
        for encoding, length in ((PublicKeyEncoding.BASE32, CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY),
                                 (PublicKeyEncoding.BASE58, CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)):
            for offset, text in ((0, b'a' * length), (length - 1, b' ')):
                with self.subTest(encoding=encoding, offset=offset):
                    edit = DatagramRelayPublicKeyEdit(b'p' * 16, b'c' * 16, encoding, offset, text, TIMESTAMP)
                    self.assertEqual(edit.offset, offset)
                    self.assertEqual(edit.text, text)
                    self.assertIs(edit.ts, TIMESTAMP)

    def test_constructor_rejects_invalid_prefixes_encoding_text_range_and_timestamp(self) -> None:
        """Reject malformed fields at the datagram boundary before serialization."""
        valid = (b'p' * 16, b'c' * 16, PublicKeyEncoding.BASE32, 0, b'abc', None)

        cases = ((0, b'p' * 15), (0, unchecked('p' * 16)), (1, b'c' * 17),
                 (1, unchecked(None)), (2, b'?'), (2, unchecked([])),
                 (4, b''), (4, unchecked('abc')),
                 (4, b'a' * (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY + 1)),
                 (4, b'0'), (4, b'\xff'), (3, -1), (3, unchecked(True)),
                 (3, unchecked(1.0)), (3, CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY),
                 (3, CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY - 2), (5, unchecked(0)))
        for index, value in cases:
            with self.subTest(field=index, value=value):
                fields = list(valid)

                fields[index] = value
                with self.assertRaises(ValidationError):
                    DatagramRelayPublicKeyEdit(*unchecked(fields))
        for text in (b'0', b'OIl', b'a' * (CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY + 1)):
            with self.subTest(base58_text=text):
                with self.assertRaises(ValidationError):
                    DatagramRelayPublicKeyEdit(b'p' * 16, b'c' * 16, PublicKeyEncoding.BASE58, 0, text)

    def test_parser_rejects_bad_framing_and_invalid_payload_fields(self) -> None:
        """Require a nonempty bounded replacement and validate the parsed fields."""
        fixed = b'p' * 16 + b'c' * 16 + PublicKeyEncoding.BASE32 + bytes(2)
        for payload in (unchecked('abc'), b'', fixed,
                        fixed + b'a' * (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY + 1),
                        fixed[:32] + b'?' + fixed[33:] + b'a',
                        fixed[:33] + b'\xff\xff' + b'a', fixed + b'0'):
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    DatagramRelayPublicKeyEdit.from_txp_rep_bytes(TIMESTAMP, payload)
