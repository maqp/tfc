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

from typing import cast
from unittest import TestCase

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.datagrams.tx_rp.classify_file_token import DatagramClassifyFileToken
from tests.unittests.datagrams.helpers import TIMESTAMP


class TestDatagramClassifyFileToken(TestCase):
    """Test prompt authorization token framing and validation."""

    def test_token_round_trip(self) -> None:
        """Preserve all token bytes and attach the receiving timestamp."""
        for token in (bytes(32), bytes(range(32))):
            with self.subTest(token=token):
                datagram = DatagramClassifyFileToken(token)
                wire     = bytes(DatagramHeader.CLASSIFY_FILE_TOKEN) + token
                self.assertEqual(datagram.to_txp_rep_bytes(), wire)
                self.assertEqual(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.CLASSIFY_FILE)
                restored = DatagramClassifyFileToken.from_txp_rep_bytes(TIMESTAMP, wire[1:])
                self.assertEqual(restored.classify_file_token, token)
                self.assertIs(restored.ts, TIMESTAMP)
                self.assertEqual(restored.to_txp_rep_bytes(), wire)

    def test_constructor_and_parser_reject_invalid_tokens(self) -> None:
        """Reject wrong types, truncated tokens, and trailing bytes."""
        invalid_tokens: tuple[object, ...] = (None, 't' * 32, bytearray(32), b'', bytes(31), bytes(33))
        for token in invalid_tokens:
            with self.subTest(token=token):
                with self.assertRaises(ValidationError):
                    DatagramClassifyFileToken(cast(bytes, token))
                with self.assertRaises(ValidationError):
                    DatagramClassifyFileToken.from_txp_rep_bytes(TIMESTAMP, cast(bytes, token))
