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

from pathlib import Path
from tempfile import TemporaryDirectory

from src.common.gateway.serial_interface import SerialInterfaceSettings, validate_serial_interfaces


class TestSerialInterfaceSettings(unittest.TestCase):
    """Test serial device selections and their JSON representation."""

    def test_constructor_preserves_path_name_and_enabled_state(self) -> None:
        """Retain whitespace and accept absolute paths without connected devices."""
        interface = SerialInterfaceSettings('/dev/nonexistent port ', ' Diode A ', False)

        self.assertEqual(interface.serial_interface, '/dev/nonexistent port ')
        self.assertEqual(interface.name, ' Diode A ')
        self.assertFalse(interface.enabled)

    def test_constructor_rejects_invalid_paths_and_names(self) -> None:
        """Reject relative paths and NUL characters at construction."""
        for path in ('', 'ttyUSB0', './ttyUSB0', '/dev/ttyUSB0\x00'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'absolute device-file path'):
                SerialInterfaceSettings(path, 'Diode', True)

        with self.assertRaisesRegex(ValueError, 'names cannot contain NUL'):
            SerialInterfaceSettings('/dev/ttyUSB0', 'Diode\x00A', True)

    def test_from_dict_defaults_optional_fields(self) -> None:
        """Default omitted names to empty and enable newly selected devices."""
        self.assertEqual(SerialInterfaceSettings.from_dict({'serial_interface': '/dev/ttyUSB0'}),
                         SerialInterfaceSettings('/dev/ttyUSB0', '', True))

    def test_json_round_trip_preserves_all_fields(self) -> None:
        """Serialize only device selection fields and preserve explicit values."""
        record = {'serial_interface': '/dev/ttyUSB0', 'name': ' Diode A ', 'enabled': False}

        interface = SerialInterfaceSettings.from_dict(record)

        self.assertEqual(interface.to_dict(), record)
        self.assertEqual(SerialInterfaceSettings.from_dict(interface.to_dict()), interface)

    def test_from_dict_rejects_non_objects(self) -> None:
        """Require a JSON object for each interface record."""
        values: tuple[object, ...] = (None, [], '/dev/ttyUSB0', 1, True)
        for value in values:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'must be a JSON object'):
                SerialInterfaceSettings.from_dict(value)

    def test_from_dict_rejects_unknown_fields(self) -> None:
        """Reject obsolete transport fields instead of silently ignoring them."""
        with self.assertRaisesRegex(ValueError, 'Unknown serial interface setting'):
            SerialInterfaceSettings.from_dict({'serial_interface': '/dev/ttyUSB0', 'baudrate': 9600})

    def test_from_dict_rejects_missing_paths_and_wrong_field_types(self) -> None:
        """Require string paths and names and actual boolean enable states."""
        records: tuple[object, ...] = ({},
                                      {'serial_interface': None},
                                      {'serial_interface': 1},
                                      {'serial_interface': '/dev/ttyUSB0', 'name': None},
                                      {'serial_interface': '/dev/ttyUSB0', 'name': 1},
                                      {'serial_interface': '/dev/ttyUSB0', 'enabled': 0},
                                      {'serial_interface': '/dev/ttyUSB0', 'enabled': 'true'},
                                      {'serial_interface': '/dev/ttyUSB0', 'enabled': None})
        for record in records:
            with self.subTest(record=record), self.assertRaisesRegex(ValueError, 'must be strings'):
                SerialInterfaceSettings.from_dict(record)

    def test_from_dict_validates_path_and_name_contents(self) -> None:
        """Apply constructor validation to records read from storage."""
        for record in ({'serial_interface': 'ttyUSB0'},
                       {'serial_interface': '/dev/ttyUSB0\x00'},
                       {'serial_interface': '/dev/ttyUSB0', 'name': 'A\x00'}):
            with self.subTest(record=record), self.assertRaises(ValueError):
                SerialInterfaceSettings.from_dict(record)


class TestValidateSerialInterfaces(unittest.TestCase):
    """Test duplicate device detection across enabled and disabled selections."""

    def test_empty_and_distinct_selections_are_valid(self) -> None:
        """Accept no selections and multiple distinct device paths."""
        validate_serial_interfaces([])
        validate_serial_interfaces([SerialInterfaceSettings('/dev/ttyUSB0', 'A', True),
                                    SerialInterfaceSettings('/dev/ttyUSB1', 'A', False)])

    def test_repeated_device_is_rejected_even_when_disabled(self) -> None:
        """Reject the same device regardless of its names or enable states."""
        for enabled in (False, True):
            with self.subTest(enabled=enabled), self.assertRaisesRegex(ValueError, 'selected by multiple interfaces'):
                validate_serial_interfaces([SerialInterfaceSettings('/dev/ttyUSB0', 'A', True),
                                            SerialInterfaceSettings('/dev/ttyUSB0', 'B', enabled)])

    def test_symlink_alias_is_rejected(self) -> None:
        """Resolve filesystem aliases before deciding whether devices are distinct."""
        with TemporaryDirectory() as directory:
            device = Path(directory) / 'device'
            alias  = Path(directory) / 'alias'
            device.touch()
            alias.symlink_to(device)

            with self.assertRaisesRegex(ValueError, 'selected by multiple interfaces'):
                validate_serial_interfaces([SerialInterfaceSettings(str(device), 'A', True),
                                            SerialInterfaceSettings(str(alias), 'B', False)])
