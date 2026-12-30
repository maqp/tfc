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
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete, DatagramRelaySetupConfirmation
from tests.unittests.datagrams.helpers import TIMESTAMP, unchecked


class TestDatagramRelaySetupMarkers(unittest.TestCase):
    """Test distinct marker headers, timestamps, and payload validation."""

    def test_markers_serialize_distinct_headers_and_accept_empty_payloads(self) -> None:
        """Represent completion and user confirmation as separate empty commands."""
        cases = (
            (DatagramRelaySetupComplete,     RelayCommand.RELAY_SETUP_COMPLETE,     DatagramRelaySetupComplete    .from_txp_rep_bytes(TIMESTAMP, b'')),
            (DatagramRelaySetupConfirmation, RelayCommand.RELAY_SETUP_CONFIRMATION, DatagramRelaySetupConfirmation.from_txp_rep_bytes(TIMESTAMP, b'')),
        )

        for datagram_type, command, restored in cases:
            with unittest.TestCase.subTest(self, command=command):
                fresh = datagram_type()

                self.assertEqual(fresh.to_txp_rep_bytes(), DatagramHeader.RELAY_COMMAND + command)
                self.assertIsNone(fresh.timestamp)
                self.assertIs(type(restored), datagram_type)
                self.assertIs(restored.timestamp, TIMESTAMP)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_marker_parsers_reject_any_payload_byte(self) -> None:
        """Require both marker payloads to remain exactly empty."""
        with self.assertRaisesRegex(ValidationError, 'relay_setup_completion'):
            DatagramRelaySetupComplete.from_txp_rep_bytes(TIMESTAMP, b'x')
        with self.assertRaisesRegex(ValidationError, 'relay_setup_confirmation'):
            DatagramRelaySetupConfirmation.from_txp_rep_bytes(TIMESTAMP, b'x')

    def test_constructors_reject_invalid_timestamp_types(self) -> None:
        """Reject non-datetime metadata before a setup marker enters Relay state."""
        with self.assertRaisesRegex(ValidationError, 'completion marker had an invalid timestamp'):
            DatagramRelaySetupComplete(unchecked(0))
        with self.assertRaisesRegex(ValidationError, 'confirmation had an invalid timestamp'):
            DatagramRelaySetupConfirmation(unchecked('timestamp'))
