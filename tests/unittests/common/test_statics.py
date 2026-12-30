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
from src.common.statics import (CompoundFieldLength, CryptoVarLength, DatagramHeader, DummyID, FieldLength,
                                FileReceptionMode, TxCommand, WinSelectHeader)
from src.common.utils.validators import validate_onion_addr

_checks = unittest.TestCase()


def test_datagram_headers_fit_the_framing_field() -> None:
    _checks.assertTrue(all(len(header.value) == FieldLength.DATAGRAM_HEADER for header in DatagramHeader))


def test_relay_and_receiver_message_lengths_include_their_respective_envelopes() -> None:
    _checks.assertEqual(CompoundFieldLength.MESSAGE_DATAGRAM, FieldLength.DATAGRAM_HEADER
                                                        + CompoundFieldLength.MESSAGE_DATAGRAM_PAYLOAD)
    _checks.assertEqual(CompoundFieldLength.MESSAGE_RECEIVER_PACKET, FieldLength.DATAGRAM_HEADER
                                                               + FieldLength.TIMESTAMP_LONG
                                                               + CompoundFieldLength.MESSAGE_RECEIVER_PAYLOAD)
    _checks.assertEqual(CompoundFieldLength.MESSAGE_RECEIVER_PAYLOAD, FieldLength.ONION_ADDRESS
                                                                + FieldLength.ORIGIN_HEADER
                                                                + CompoundFieldLength.MESSAGE_CT)


class TestRetiredFileTransferWindow(unittest.TestCase):
    """Keep the removed file-transfer window out of the command and selection protocol."""

    def test_file_transfer_window_command_and_header_are_unavailable(self) -> None:
        """Reject /fw and prevent a file-transfer window selection header from returning."""
        with self.assertRaises(ValueError):
            TxCommand('fw')
        self.assertFalse(hasattr(WinSelectHeader, 'FILE_TRANSFERS'))


class TestFileReceptionMode(unittest.TestCase):
    """Keep the displayed choices and stored values stable."""

    def test_mode_labels_and_stored_bytes(self) -> None:
        """Check each setting's label and one-byte representation."""
        for mode, label, encoded in ((FileReceptionMode.REJECT_AUTOMATICALLY, 'Reject automatically', b'\x00'),
                                     (FileReceptionMode.ACCEPT_MANUALLY,      'Accept manually',      b'\x01'),
                                     (FileReceptionMode.ACCEPT_AUTOMATICALLY, 'Accept automatically', b'\x02')):
            with self.subTest(mode=mode):
                self.assertEqual(mode.label, label)
                self.assertEqual(mode.to_byte(), encoded)


class TestProtocolRelationships(unittest.TestCase):
    """Keep related constants compatible across protocol consumers."""

    def test_contact_and_group_log_selectors_have_different_lengths(self) -> None:
        """Distinguish raw keys and group IDs by length, including profile-scoped forms."""
        self.assertNotEqual(FieldLength.GROUP_ID, CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)

    def test_group_management_headers_fit_the_datagram_framing_field(self) -> None:
        """Relay parses group-management messages through the datagram header field."""
        self.assertEqual(FieldLength.GROUP_MGMT_HEADER, FieldLength.DATAGRAM_HEADER)

    def test_database_placeholder_addresses_are_distinct_valid_reserved_addresses(self) -> None:
        """Require valid checksums before rejecting either database padding account."""
        addresses = (DummyID.DUMMY_CONTACT, DummyID.DUMMY_MEMBER)
        self.assertEqual(len(set(addresses)), len(addresses))

        for address in addresses:
            with self.subTest(address=address):
                with self.assertRaisesRegex(ValidationError, '^Error: Can not add reserved address\\.$'):
                    validate_onion_addr(address)
