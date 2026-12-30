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

from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.tx_rp.command.command_security import (
    DatagramRelayCommandClearCiphertextCache,
    DatagramRelayCommandClearPacketHistory,
    DatagramRelayCommandExitTFC,
    DatagramRelayCommandScreenReset,
    DatagramRelayCommandWipeSystem,
)


class TestDatagramRelaySecurityCommands(unittest.TestCase):
    """Test the five distinct security command markers and their empty payloads."""

    def test_each_command_has_an_exact_header(self) -> None:
        """Serialize each security action with its distinct command header."""
        cases = (
            (DatagramRelayCommandClearCiphertextCache, RelayCommand.CLEAR_CIPHERTEXT_CACHE),
            (DatagramRelayCommandClearPacketHistory,   RelayCommand.CLEAR_PACKET_HISTORY),
            (DatagramRelayCommandScreenReset,          RelayCommand.RESET_SCREEN),
            (DatagramRelayCommandExitTFC,              RelayCommand.EXIT_TFC),
            (DatagramRelayCommandWipeSystem,           RelayCommand.WIPE_SYSTEM),
        )

        for datagram_type, command in cases:
            with self.subTest(command=command):
                self.assertEqual(datagram_type().to_txp_rep_bytes(), DatagramHeader.RELAY_COMMAND + command)
