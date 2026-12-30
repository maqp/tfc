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
from types import SimpleNamespace
from unittest.mock import patch

from src.common.crypto.pt_ct import CommandHeaderCT, PassthroughFileCT, PassthroughFilePT
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CompoundFieldLength, DatagramHeader, FieldLength, ProgramID
from src.common.utils.encoding import ts_to_bytes
from src.common.utils.io_replay import make_numbered_packet
from src.common.utils.replay_validation import cached_packet_size_limit, validate_cached_packet
from src.datagrams.tx_rx.passthrough_file import (
    DatagramFilePassthrough,
    deserialize_passthrough_file,
    pack_passthrough_file,
    serialize_passthrough_file,
    unpack_passthrough_file,
)


class TestDatagramFilePassthrough(unittest.TestCase):
    """Verify wire framing, record bounds, and cached Passthrough packets."""

    def test_round_trips_ciphertext_across_both_links(self) -> None:
        """Preserve ciphertext and add a timestamp on the Relay-to-Receiver link."""
        timestamp = datetime(2026, 12, 2, 13, 30)
        header_ct = CommandHeaderCT(b'h' * CompoundFieldLength.CT_HEADER)
        file_ct   = PassthroughFileCT(b'f' * 1024)
        datagram  = DatagramFilePassthrough(header_ct, file_ct)

        payload = header_ct.ct_bytes + file_ct.ct_bytes
        tx_data = DatagramHeader.PASSTHROUGH_FILE + payload
        rx_data = DatagramHeader.PASSTHROUGH_FILE + ts_to_bytes(timestamp) + payload
        self.assertEqual(datagram.to_txp_rep_bytes(), tx_data)
        with self.assertRaises(SoftError):
            datagram.to_rep_rxp_bytes()

        forwarded = DatagramFilePassthrough.from_txp_rep_bytes(timestamp, payload)
        self.assertEqual(forwarded.to_rep_rxp_bytes(), rx_data)
        received = DatagramFilePassthrough.from_rep_rxp_bytes(timestamp, payload)
        self.assertEqual(received.ts, timestamp)
        self.assertEqual(received.ct_header.ct_bytes, header_ct.ct_bytes)
        self.assertEqual(received.file_ct.ct_bytes, file_ct.ct_bytes)

        base_limit = CompoundFieldLength.NUMBERED_DATAGRAM_HEADER + DatagramFilePassthrough.MAX_PAYLOAD_SIZE
        for namespace, data, limit in ((ProgramID.TX, tx_data, base_limit),
                                       (ProgramID.RP, rx_data, base_limit + FieldLength.TIMESTAMP_LONG)):
            with self.subTest(namespace=namespace):
                packet = make_numbered_packet(1, data)
                self.assertEqual(cached_packet_size_limit(namespace, packet), limit)
                validate_cached_packet(namespace, 1, packet)

    def test_rejects_truncated_or_oversized_ciphertext(self) -> None:
        """Check wire limits before any file decryption."""
        header_ct   = b'h' * CompoundFieldLength.CT_HEADER
        min_file_ct = b'f' * (DatagramFilePassthrough.CT_OVERHEAD + 3)
        timestamp   = datetime.now()
        with patch.object(DatagramFilePassthrough, 'MAX_PAYLOAD_SIZE', len(header_ct + min_file_ct)):
            for payload in (header_ct[:-1], header_ct + min_file_ct[:-1], header_ct + min_file_ct + b'x'):
                with self.subTest(length=len(payload)), self.assertRaises(ValidationError):
                    DatagramFilePassthrough.from_txp_rep_bytes(timestamp, payload)
            self.assertEqual(DatagramFilePassthrough.from_txp_rep_bytes(timestamp, header_ct + min_file_ct)
                             .file_ct.ct_bytes, min_file_ct)


class TestPassthroughFile(unittest.TestCase):
    """Validate file framing at both ends of the authenticated file datagram."""

    def test_round_trips_binary_and_empty_files(self) -> None:
        """Preserve Unicode names and every byte after the first separator."""
        name = 'résumé.txt'
        for contents in (b'', b'first\x00last\xff'):
            with self.subTest(contents=contents):
                plaintext = serialize_passthrough_file(name, contents)
                self.assertEqual(plaintext.pt_bytes, name.encode() + b'\x00' + contents)
                self.assertEqual(deserialize_passthrough_file(plaintext), (name, contents))

    def test_compresses_only_when_the_wire_payload_shrinks(self) -> None:
        """Round-trip compressible data and use raw framing for small files."""
        for contents, encoding in ((b'', b'\x00'), (b'a' * 4096, b'\x01')):
            with self.subTest(encoding=encoding):
                plaintext = serialize_passthrough_file('file', contents)
                packed    = pack_passthrough_file(plaintext)
                self.assertEqual(packed.pt_bytes[:1], encoding)
                self.assertEqual(unpack_passthrough_file(packed, 1).pt_bytes, plaintext.pt_bytes)
                if encoding == b'\x01':
                    self.assertLess(len(packed), len(plaintext))

    def test_rejects_bad_file_encodings_and_oversized_raw_payloads(self) -> None:
        """Bound raw data as well as deflate output and check the encoding byte."""
        with self.assertRaisesRegex(ValidationError, 'unknown encoding'):
            unpack_passthrough_file(PassthroughFilePT(b'\xfffile'), 1)
        with self.assertRaisesRegex(ValidationError, 'maximum decompressed file size'):
            unpack_passthrough_file(PassthroughFilePT(b'\x00' + bytes(1_000_001)), 1)
        with self.assertRaisesRegex(SoftError, 'Decompression failed'):
            unpack_passthrough_file(PassthroughFilePT(b'\x01file'), 1)

    def test_rejects_invalid_basenames_on_both_ends(self) -> None:
        """Reject traversal, empty names, control characters, and oversized UTF-8 names."""
        for name in ('', '.', '..', '../file', 'folder\\file', 'file\nname', 'é' * 128):
            with self.subTest(name=name):
                with self.assertRaises(ValidationError):
                    serialize_passthrough_file(name, b'')
                plaintext = PassthroughFilePT(name.encode() + b'\x00')
                with self.assertRaises(ValidationError):
                    deserialize_passthrough_file(plaintext)

        with self.assertRaisesRegex(ValidationError, 'printable basename'):
            serialize_passthrough_file('file\x00name', b'')

    def test_rejects_invalid_encoding_and_missing_separator(self) -> None:
        """Reject unencodable names and malformed file framing."""
        with self.assertRaisesRegex(ValidationError, 'valid UTF-8'):
            serialize_passthrough_file('file\udcff', b'')
        for payload, reason in ((b'file', 'separator'), (b'\xff\x00', 'valid UTF-8')):
            with self.subTest(payload=payload), self.assertRaisesRegex(ValidationError, reason):
                deserialize_passthrough_file(PassthroughFilePT(payload))

    def test_rejects_file_above_the_size_limit(self) -> None:
        """Reject oversized file bytes on both sides without rejecting the exact limit."""
        with patch('src.datagrams.tx_rx.passthrough_file.RelayLimits', SimpleNamespace(MAX_FILE_SIZE=4)):
            plaintext = serialize_passthrough_file('file', b'1234')
            self.assertEqual(deserialize_passthrough_file(plaintext), ('file', b'1234'))
            with self.assertRaisesRegex(ValidationError, 'too large'):
                serialize_passthrough_file('file', b'12345')
            with self.assertRaisesRegex(ValidationError, 'too large'):
                deserialize_passthrough_file(PassthroughFilePT(b'file\x0012345'))
