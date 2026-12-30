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

from multiprocessing import Manager
from pathlib import Path
from tempfile import TemporaryDirectory

from src.common.gateway.local_test import LocalTestDiodeLink
from src.common.gateway.serial_interface import SerialInterfaceSettings


class TestLocalTestDiodeLink(unittest.TestCase):
    """Test mock socket addresses and interface changes shared with workers."""

    def test_address_uses_device_number_and_endpoint_side(self) -> None:
        """Keep distinct device endpoints within the owned socket directory."""
        with TemporaryDirectory() as directory, Manager() as manager:
            link = LocalTestDiodeLink(directory, manager.list())

            self.assertEqual(link.address('/dev/ttyUSB0', 'tx'), str(Path(directory) / '0-tx.sock'))
            self.assertEqual(link.address('/dev/ttyUSB0', 'rx'), str(Path(directory) / '0-rx.sock'))
            self.assertEqual(link.address('/dev/ttyUSB12', 'tx'), str(Path(directory) / '12-tx.sock'))

    def test_configure_replaces_shared_interfaces_with_sequential_devices(self) -> None:
        """Publish names and enable states while assigning mock device paths."""
        with TemporaryDirectory() as directory, Manager() as manager:
            shared = manager.list([SerialInterfaceSettings('/dev/ttyUSB99', 'Old', True)])
            link   = LocalTestDiodeLink(directory, shared)

            interfaces = [SerialInterfaceSettings('/dev/ttyACM5', ' Diode A ', True),
                          SerialInterfaceSettings('/dev/ttyUSB9', '', False)]
            link.configure(interfaces)

            expected = [SerialInterfaceSettings('/dev/ttyUSB0', ' Diode A ', True),
                        SerialInterfaceSettings('/dev/ttyUSB1', '', False)]
            self.assertEqual(list(shared), expected)
            self.assertEqual(interfaces[0].serial_interface, '/dev/ttyACM5')
            self.assertEqual(interfaces[1].serial_interface, '/dev/ttyUSB9')

            link.configure([SerialInterfaceSettings('/dev/ttyUSB8', 'Replacement', False)])
            self.assertEqual(list(shared), [SerialInterfaceSettings('/dev/ttyUSB0', 'Replacement', False)])

    def test_configure_empty_selection_clears_shared_interfaces(self) -> None:
        """Remove stale devices when all mock interfaces are deleted."""
        with TemporaryDirectory() as directory, Manager() as manager:
            shared = manager.list([SerialInterfaceSettings('/dev/ttyUSB0', 'Old', True)])
            link   = LocalTestDiodeLink(directory, shared)
            link.configure([])

            self.assertEqual(list(shared), [])
