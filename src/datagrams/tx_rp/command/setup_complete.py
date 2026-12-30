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
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelaySetupComplete(DatagramRelayCommand):
    """Mark the ordered end of one complete profile, contact, and group setup batch."""

    def __init__(self, timestamp: O[datetime] = None) -> None:
        """Create a setup completion marker with an optional receive timestamp."""
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Relay setup completion marker had an invalid timestamp.')

        self._timestamp = timestamp

    @property
    def timestamp(self) -> O[datetime]:
        """Return the receive timestamp when the marker came from the wire."""
        return self._timestamp

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the payload-free marker for the Transmitter-to-Relay boundary."""
        return DatagramHeader.RELAY_COMMAND + RelayCommand.RELAY_SETUP_COMPLETE

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact payload-free setup completion marker."""
        validate_bytes(datagram_bytes,
                       label         = 'relay_setup_completion',
                       is_length     = 0,
                       empty_allowed = True)

        return cls(timestamp=timestamp)


class DatagramRelaySetupConfirmation(DatagramRelayCommand):
    """Confirm that the user authenticated the active Relay setup batch."""

    def __init__(self, timestamp: O[datetime] = None) -> None:
        """Create a setup confirmation with an optional receive timestamp."""
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Relay setup confirmation had an invalid timestamp.')

        self._timestamp = timestamp

    @property
    def timestamp(self) -> O[datetime]:
        """Return the receive timestamp when the confirmation came from the wire."""
        return self._timestamp

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the payload-free confirmation for the Transmitter-to-Relay boundary."""
        return DatagramHeader.RELAY_COMMAND + RelayCommand.RELAY_SETUP_CONFIRMATION

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact payload-free Relay setup confirmation."""
        validate_bytes(datagram_bytes,
                       label         = 'relay_setup_confirmation',
                       is_length     = 0,
                       empty_allowed = True)

        return cls(timestamp=timestamp)
