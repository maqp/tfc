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

from src.common.entities.assembly_packet_headers import (
    APPEND_OF_LONG_HEADERS,
    CANCEL_HEADERS,
    COMMAND_PAYLOAD_HEADERS,
    CONTACT_ASSEMBLY_PACKET_HEADERS,
    END_OF_LONG_HEADERS,
    FILE_PAYLOAD_HEADERS,
    FIRST_OF_LONG_HEADERS,
    MESSAGE_PAYLOAD_HEADERS,
    NOISE_HEADERS,
    SHORT_PAYLOAD_HEADERS,
)
from src.common.statics import AsmPacket


class TestAssemblyPacketHeaders(unittest.TestCase):
    """Test packet-header groups used by packet assembly."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Header Groups                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_payload_groups_partition_every_assembly_packet_header(self) -> None:
        """Classify every protocol header into exactly one payload family."""
        self.assertEqual(MESSAGE_PAYLOAD_HEADERS, frozenset((
            AsmPacket.M_S_HEADER, AsmPacket.M_L_HEADER, AsmPacket.M_A_HEADER,
            AsmPacket.M_E_HEADER, AsmPacket.M_C_HEADER, AsmPacket.P_N_HEADER)))
        self.assertEqual(FILE_PAYLOAD_HEADERS, frozenset((
            AsmPacket.F_S_HEADER, AsmPacket.F_L_HEADER, AsmPacket.F_A_HEADER,
            AsmPacket.F_E_HEADER, AsmPacket.F_C_HEADER)))
        self.assertEqual(COMMAND_PAYLOAD_HEADERS, frozenset((
            AsmPacket.C_S_HEADER, AsmPacket.C_L_HEADER, AsmPacket.C_A_HEADER,
            AsmPacket.C_E_HEADER, AsmPacket.C_C_HEADER, AsmPacket.C_N_HEADER)))
        self.assertEqual(MESSAGE_PAYLOAD_HEADERS | FILE_PAYLOAD_HEADERS | COMMAND_PAYLOAD_HEADERS,
                         frozenset(AsmPacket))

    def test_contact_and_assembly_state_groups_have_exact_members(self) -> None:
        """Keep routing and payload-state classifications mutually accurate."""
        self.assertEqual(CONTACT_ASSEMBLY_PACKET_HEADERS, MESSAGE_PAYLOAD_HEADERS | FILE_PAYLOAD_HEADERS)
        self.assertEqual(SHORT_PAYLOAD_HEADERS,  frozenset((AsmPacket.M_S_HEADER, AsmPacket.F_S_HEADER, AsmPacket.C_S_HEADER)))
        self.assertEqual(FIRST_OF_LONG_HEADERS,  frozenset((AsmPacket.M_L_HEADER, AsmPacket.F_L_HEADER, AsmPacket.C_L_HEADER)))
        self.assertEqual(APPEND_OF_LONG_HEADERS, frozenset((AsmPacket.M_A_HEADER, AsmPacket.F_A_HEADER, AsmPacket.C_A_HEADER)))
        self.assertEqual(END_OF_LONG_HEADERS,    frozenset((AsmPacket.M_E_HEADER, AsmPacket.F_E_HEADER, AsmPacket.C_E_HEADER)))
        self.assertEqual(CANCEL_HEADERS,         frozenset((AsmPacket.M_C_HEADER, AsmPacket.F_C_HEADER, AsmPacket.C_C_HEADER)))
        self.assertEqual(NOISE_HEADERS,          frozenset((AsmPacket.P_N_HEADER, AsmPacket.C_N_HEADER)))
