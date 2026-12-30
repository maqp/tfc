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
from unittest.mock import MagicMock

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, RelayLimits
from src.datagrams.rp_rx.classify_file import (
    CLASSIFY_MAX_FRAGMENT_COUNT,
    DatagramClassifyCommit,
    DatagramClassifyFileCancel,
    DatagramClassifyFileFragment,
    validate_classified_file_name,
)
from tests.unittests.datagrams.helpers import TIMESTAMP, TIMESTAMP_BYTES


TOKEN    = bytes(range(32))
CHECKSUM = b'h' * 32


class TestClassifiedFileName(TestCase):
    """Test portable basenames and UTF-8 byte limits."""

    def test_valid_names(self) -> None:
        """Accept printable Unicode and preserve surrounding spaces."""
        for name in ('report.txt', ' résumé 🧅.txt ', 'a' * 255, 'é' * 127 + 'a'):
            with self.subTest(name=name):
                validate_classified_file_name(name)

    def test_invalid_names(self) -> None:
        """Reject traversal, control characters, and oversized encoded names."""
        for name in ('', '.', '..', 'dir/file', 'dir\\file', 'a\x00b', 'a\nb', '\ud800', 'a' * 256, 'é' * 128):
            with self.subTest(name=name):
                with self.assertRaises(ValidationError):
                    validate_classified_file_name(name)

    def test_encoding_failure_is_translated(self) -> None:
        """Exercise the defensive encoding failure after the printable check."""
        name = MagicMock(wraps='report.txt')
        name.isprintable.return_value = True
        name.encode.side_effect = UnicodeEncodeError('utf-8', '\ud800', 0, 1, 'surrogate')
        with self.assertRaisesRegex(ValidationError, 'not valid UTF-8') as raised:
            validate_classified_file_name(name)
        self.assertIsInstance(raised.exception.__cause__, UnicodeEncodeError)


class TestClassifyControlDatagrams(TestCase):
    """Test cancellation and commitment token framing."""

    def test_cancel_round_trip(self) -> None:
        """Preserve the authorized token and cancellation timestamp."""
        datagram = DatagramClassifyFileCancel(TOKEN, TIMESTAMP)
        wire     = bytes(DatagramHeader.CLASSIFY_FILE_CANCEL) + TIMESTAMP_BYTES + TOKEN
        self.assertEqual(datagram.to_rep_rxp_bytes(), wire)
        self.assertEqual(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.CLASSIFY_FILE)
        restored = DatagramClassifyFileCancel.from_rep_rxp_bytes(TIMESTAMP, wire[9:])
        self.assertEqual(restored.classify_file_token, TOKEN)
        self.assertIs(restored.ts, TIMESTAMP)
        self.assertEqual(restored.to_rep_rxp_bytes(), wire)

    def test_commit_round_trip(self) -> None:
        """Preserve the token and digest in their fixed wire positions."""
        datagram = DatagramClassifyCommit(TOKEN, CHECKSUM, TIMESTAMP)
        wire     = bytes(DatagramHeader.CLASSIFY_COMMIT) + TIMESTAMP_BYTES + TOKEN + CHECKSUM
        self.assertEqual(datagram.to_rep_rxp_bytes(), wire)
        self.assertEqual(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.CLASSIFY_FILE)
        restored = DatagramClassifyCommit.from_rep_rxp_bytes(TIMESTAMP, wire[9:])
        self.assertEqual(restored.classify_file_token, TOKEN)
        self.assertEqual(restored.file_hash, CHECKSUM)
        self.assertIs(restored.ts, TIMESTAMP)
        self.assertEqual(restored.to_rep_rxp_bytes(), wire)

    def test_invalid_tokens_and_digests(self) -> None:
        """Reject invalid field types and lengths in constructors and parsers."""
        invalid_fields: tuple[object, ...] = (None, 'x' * 32, bytearray(32), b'', bytes(31), bytes(33))
        for field in invalid_fields:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError):
                    DatagramClassifyFileCancel(cast(bytes, field), TIMESTAMP)
                with self.assertRaises(ValidationError):
                    DatagramClassifyFileCancel.from_rep_rxp_bytes(TIMESTAMP, cast(bytes, field))
                with self.assertRaises(ValidationError):
                    DatagramClassifyCommit(cast(bytes, field), CHECKSUM, TIMESTAMP)
                with self.assertRaises(ValidationError):
                    DatagramClassifyCommit(TOKEN, cast(bytes, field), TIMESTAMP)
        for payload in (b'', bytes(63), bytes(65)):
            with self.assertRaises(ValidationError):
                DatagramClassifyCommit.from_rep_rxp_bytes(TIMESTAMP, payload)


class TestDatagramClassifyFileFragment(TestCase):
    """Test bounded fragments, counters, checksum placement, and wire parsing."""

    def test_fragment_round_trips(self) -> None:
        """Serialize exact framing for nonfinal, single, and maximum final fragments."""
        cases = ((1, 2, b'x' * RelayLimits.FILE_FRAGMENT_SIZE, None),
                 (1, 1, b'x', CHECKSUM),
                 (CLASSIFY_MAX_FRAGMENT_COUNT, CLASSIFY_MAX_FRAGMENT_COUNT,
                  b'x' * RelayLimits.FILE_FRAGMENT_SIZE, CHECKSUM))
        for number, total, payload, checksum in cases:
            with self.subTest(number=number, total=total):
                datagram = DatagramClassifyFileFragment(TOKEN, number, total, payload, checksum, TIMESTAMP)
                body     = TOKEN + number.to_bytes(8) + total.to_bytes(8) + payload + (checksum or b'')
                wire     = bytes(DatagramHeader.CLASSIFY_FILE_FRAGMENT) + TIMESTAMP_BYTES + body
                self.assertEqual(datagram.to_rep_rxp_bytes(), wire)
                self.assertEqual(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.CLASSIFY_FILE)
                restored = DatagramClassifyFileFragment.from_rep_rxp_bytes(TIMESTAMP, body)
                self.assertEqual(restored.classify_file_token, TOKEN)
                self.assertEqual(restored.packet_number, number)
                self.assertEqual(restored.packet_total, total)
                self.assertEqual(restored.payload_fragment, payload)
                self.assertEqual(restored.payload_checksum, checksum)
                self.assertIs(restored.ts, TIMESTAMP)
                self.assertEqual(restored.to_rep_rxp_bytes(), wire)

    def test_invalid_fragment_fields(self) -> None:
        """Reject invalid counters, payload bounds, and misplaced checksums."""
        cases = ((True, 1, b'x', CHECKSUM),
                 (1, False, b'x', CHECKSUM),
                 (0, 1, b'x', CHECKSUM),
                 (1, 0, b'x', CHECKSUM),
                 (CLASSIFY_MAX_FRAGMENT_COUNT + 1, CLASSIFY_MAX_FRAGMENT_COUNT, b'x', CHECKSUM),
                 (1, CLASSIFY_MAX_FRAGMENT_COUNT + 1, b'x', CHECKSUM),
                 (2, 1, b'x', CHECKSUM),
                 (1, 1, b'', CHECKSUM),
                 (1, 1, b'x' * (RelayLimits.FILE_FRAGMENT_SIZE + 1), CHECKSUM),
                 (1, 1, b'x', None),
                 (1, 1, b'x', bytes(31)),
                 (1, 2, b'x' * RelayLimits.FILE_FRAGMENT_SIZE, CHECKSUM),
                 (1, 2, b'x', None))
        for number, total, payload, checksum in cases:
            with self.subTest(number=number, total=total, length=len(payload), checksum=checksum):
                with self.assertRaises(ValidationError):
                    DatagramClassifyFileFragment(TOKEN, number, total, payload, checksum, TIMESTAMP)
        with self.assertRaises(ValidationError):
            DatagramClassifyFileFragment(TOKEN[:-1], 1, 1, b'x', CHECKSUM, TIMESTAMP)

    def test_parser_rejects_invalid_framing(self) -> None:
        """Reject truncated counters, missing final data, and oversized wire payloads."""
        prefix = TOKEN + (1).to_bytes(8) + (1).to_bytes(8)
        for body in (b'', prefix, prefix + b'x', prefix + CHECKSUM,
                     prefix + b'x' * (RelayLimits.FILE_FRAGMENT_SIZE + 33)):
            with self.subTest(length=len(body)):
                with self.assertRaises(ValidationError):
                    DatagramClassifyFileFragment.from_rep_rxp_bytes(TIMESTAMP, body)
