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

import os.path

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SerialInterfaceSettings:
    """Retain one device's selection; baud rate and RS settings are shared globally."""
    serial_interface : str
    name             : str
    enabled          : bool

    def __post_init__(self) -> None:
        """Reject invalid paths and names without requiring a connected device."""
        if not os.path.isabs(self.serial_interface) or '\x00' in self.serial_interface:
            raise ValueError('Enter an absolute device-file path.')
        if '\x00' in self.name:
            raise ValueError('Interface names cannot contain NUL characters.')

    @classmethod
    def from_dict(cls, value: object) -> 'SerialInterfaceSettings':
        """Validate an interface record read from manually editable JSON."""
        if not isinstance(value, dict):
            raise ValueError('Each serial interface must be a JSON object.')
        allowed = {'serial_interface', 'name', 'enabled'}
        if value.keys() - allowed:
            raise ValueError('Unknown serial interface setting.')

        path    = value.get('serial_interface')
        name    = value.get('name', '')
        enabled = value.get('enabled', True)
        if not isinstance(path, str) or not isinstance(name, str) or not isinstance(enabled, bool):
            raise ValueError('Interface path and name must be strings; enabled must be a boolean.')

        return cls(path, name, enabled)

    def to_dict(self) -> dict[str, str | bool | int]:
        """Serialize the device selection without global transport settings."""
        record: dict[str, str | bool | int] = {'serial_interface': self.serial_interface,
                                              'name': self.name,
                                              'enabled': self.enabled}
        return record


def validate_serial_interfaces(interfaces: Sequence[SerialInterfaceSettings]) -> None:
    """Reject repeated devices, including aliases and disabled entries."""
    selected: set[str] = set()
    for interface in interfaces:
        device = os.path.realpath(interface.serial_interface)
        if device in selected:
            raise ValueError(f'Device file {interface.serial_interface} is selected by multiple interfaces.')
        selected.add(device)
