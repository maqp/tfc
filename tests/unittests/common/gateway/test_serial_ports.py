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

from src.common.gateway.serial_ports import known_uart_ports


class TestKnownUartPorts(unittest.TestCase):
    """Test Linux serial driver discovery and rejection of malformed records."""

    def test_identified_ports_are_returned_without_unknown_ports(self) -> None:
        """Read port numbers independently of ordering and ignore unknown UARTs."""
        driver_output = ('serinfo:1.0 driver revision:\n'
                         '2: uart:16550A port:000003E8 irq:4\n'
                         '0: uart:unknown port:000003F8 irq:4\n'
                         '1: uart:PL011 mmio:0x1000 irq:5\n'
                         '2: uart:16550A port:000003E8 irq:4\n')

        self.assertEqual(known_uart_ports(driver_output), {'/dev/ttyS1', '/dev/ttyS2'})

    def test_header_only_and_blank_lines_return_no_devices(self) -> None:
        """Accept empty driver tables and whitespace between records."""
        for driver_output in ('serinfo:1.0', 'serinfo:1.0\n\n \t\n', 'serinfo:1.0\n0: uart:unknown\n'):
            with self.subTest(driver_output=driver_output):
                self.assertEqual(known_uart_ports(driver_output), set())

    def test_missing_or_invalid_header_is_rejected(self) -> None:
        """Require the serial driver's identifying first line."""
        for driver_output in ('', '\n', '0: uart:16550A', ' serinfo:1.0', 'serinfo'):
            with self.subTest(driver_output=driver_output), self.assertRaisesRegex(ValueError, 'Missing serial driver'):
                known_uart_ports(driver_output)

    def test_malformed_record_fields_are_rejected(self) -> None:
        """Require a port label followed by the UART field."""
        for entry in ('0:', '0 uart:16550A', '0: type:16550A'):
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, 'Invalid serial driver entry'):
                known_uart_ports(f'serinfo:1.0\n{entry}\n')

    def test_invalid_port_numbers_and_empty_uart_types_are_rejected(self) -> None:
        """Require ASCII decimal port numbers and a nonempty UART type."""
        for entry in (': uart:16550A', 'a: uart:16550A', '-1: uart:16550A',
                      '1.0: uart:16550A', '١: uart:16550A', '0: uart:'):
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, 'port number or UART type'):
                known_uart_ports(f'serinfo:1.0\n{entry}\n')
