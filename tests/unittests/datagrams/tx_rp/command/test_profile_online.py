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
from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline, DatagramRelayTakeProfileOffline
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


class TestDatagramRelayProfileOnlineCommands(unittest.TestCase):
    """Test online state, profile identity, framing, and parser boundaries."""

    def test_online_and_offline_commands_preserve_state_and_profile(self) -> None:
        """Use distinct command headers around the same profile address."""
        payload: bytes = WORK.onion_address.encode()
        cases = (
            (True,  RelayCommand.PROFILE_ONLINE,  DatagramRelayBringProfileOnline, DatagramRelayBringProfileOnline.from_txp_rep_bytes(TIMESTAMP, payload)),
            (False, RelayCommand.PROFILE_OFFLINE, DatagramRelayTakeProfileOffline, DatagramRelayTakeProfileOffline.from_txp_rep_bytes(TIMESTAMP, payload)),
        )

        for online, command, datagram_type, restored in cases:
            with self.subTest(online=online):
                datagram = datagram_type(WORK)

                self.assertEqual(datagram.to_txp_rep_bytes(), DatagramHeader.RELAY_COMMAND + command + payload)
                self.assertIs(datagram.profile_pub_key, WORK)
                self.assertEqual(datagram.onion_address, WORK.onion_address)
                self.assertIs(datagram.online, online)
                self.assertIsNone(datagram.timestamp)
                self.assertIs(type(restored), datagram_type)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertIs(restored.online, online)
                self.assertIs(restored.timestamp, TIMESTAMP)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_constructors_reject_wrong_profile_role_and_timestamp_type(self) -> None:
        """Require a local profile identity and optional datetime metadata."""
        with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile'):
            DatagramRelayBringProfileOnline(unchecked(ALICE))
        with self.assertRaisesRegex(ValidationError, 'invalid timestamp'):
            DatagramRelayTakeProfileOffline(WORK, unchecked(0))

    def test_parser_rejects_wrong_payload_lengths_and_old_prefix(self) -> None:
        """Require exactly one complete encoded Onion Address."""
        payload: bytes = WORK.onion_address.encode()

        for malformed in (b'', payload[:-1], payload + b'x'):
            with self.subTest(length=len(malformed)):
                with self.assertRaisesRegex(ValidationError, 'profile_online'):
                    DatagramRelayBringProfileOnline.from_txp_rep_bytes(TIMESTAMP, malformed)
        with self.assertRaisesRegex(ValidationError, 'profile_online'):
            DatagramRelayBringProfileOnline.from_txp_rep_bytes(TIMESTAMP, b'\x01' + WORK.onion_address.encode())

    def test_parser_translates_non_ascii_and_invalid_profile_addresses(self) -> None:
        """Report address decoding and validation failures as command errors."""
        with self.assertRaisesRegex(ValidationError, 'command address was not ASCII'):
            DatagramRelayTakeProfileOffline.from_txp_rep_bytes(TIMESTAMP, b'\xff' * 56)
        with self.assertRaisesRegex(ValidationError, 'invalid profile address'):
            DatagramRelayTakeProfileOffline.from_txp_rep_bytes(TIMESTAMP, b'a' * 56)
