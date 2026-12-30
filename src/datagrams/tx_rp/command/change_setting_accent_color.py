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

from datetime import datetime
from typing import Optional as O, Self

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, RelayCommand
from src.common.types_custom import StrAccentColor
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


ACCENT_COLOR_LENGTH  = 7
LOWERCASE_HEX_DIGITS = frozenset('0123456789abcdef')


def _validate_accent_color(accent_color: str) -> StrAccentColor:
    """Require a color in lowercase #rrggbb format."""
    if not isinstance(accent_color, str):
        raise ValidationError('Accent color had an invalid type.')
    if (len(accent_color) != ACCENT_COLOR_LENGTH
            or accent_color[0] != '#'
            or any(character not in LOWERCASE_HEX_DIGITS for character in accent_color[1:])):
        raise ValidationError('Accent color must use lowercase #rrggbb.')
    return StrAccentColor(accent_color)


class DatagramSetAccentColor(DatagramRelayCommand):
    """Send a lowercase #rrggbb accent color from Transmitter to Relay."""

    def __init__(self,
                 accent_color : str,
                 timestamp    : O[datetime] = None,
                 ) -> None:
        """Create an accent-color datagram."""
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Accent-color datagram had an invalid timestamp.')

        self.__accent_color = _validate_accent_color(accent_color)
        self._timestamp     = timestamp

    @property
    def accent_color(self) -> StrAccentColor:
        """Return the accent color in lowercase #rrggbb format."""
        return self.__accent_color

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the datagram for transport from Transmitter Program to Relay Program."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.SET_ACCENT_COLOR
                + self.__accent_color.encode('ascii'))

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact accent color after its Relay command header."""
        validate_bytes(datagram_bytes, label='accent_color', is_length=ACCENT_COLOR_LENGTH)

        try:
            accent_color = datagram_bytes.decode('ascii')
        except UnicodeDecodeError as exc:
            raise ValidationError('Accent-color datagram was not ASCII.') from exc

        return cls(accent_color, timestamp)
