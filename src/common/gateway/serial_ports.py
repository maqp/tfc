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


def known_uart_ports(driver_output: str) -> set[str]:
    """Read identified ttyS devices from Linux's /proc/tty/driver/serial output."""
    lines = driver_output.splitlines()
    if not lines or not lines[0].startswith('serinfo:'):
        raise ValueError('Missing serial driver information header.')

    devices: set[str] = set()
    for line in lines[1:]:
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 2 or not fields[0].endswith(':') or not fields[1].startswith('uart:'):
            raise ValueError('Invalid serial driver entry.')

        number = fields[0][:-1]
        uart   = fields[1][5:]
        if not number.isascii() or not number.isdecimal() or not uart:
            raise ValueError('Invalid serial driver port number or UART type.')
        if uart != 'unknown':
            devices.add(f'/dev/ttyS{number}')

    return devices
