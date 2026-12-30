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

---

Source-to-Relay commands to bring an Onion Service profile online or offline.
"""

from datetime import datetime
from typing import Optional as O, Self

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, FieldLength, RelayCommand
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class _DatagramRelayProfileOnlineCommand(DatagramRelayCommand):
    """Encode a profile's requested online state in the Relay command header."""

    ONLINE  : bool
    COMMAND : RelayCommand

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Create an online or offline command for one validated profile."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Relay profile online command had an invalid OnionPublicKeyProfile.')
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Relay profile online command had an invalid timestamp.')

        self.__profile_id = profile_pub_key
        self._timestamp   = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the profile whose online state the command requests."""
        return self.__profile_id

    @property
    def online(self) -> bool:
        """Return the online status of the profile."""
        return self.ONLINE

    @property
    def timestamp(self) -> O[datetime]:
        """Return the timestamp."""
        return self._timestamp

    @property
    def onion_address(self) -> str:
        """Return the Relay-visible stable profile discriminator."""
        return self.profile_pub_key.onion_address

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the profile command for the Transmitter-to-Relay boundary."""
        return (DatagramHeader.RELAY_COMMAND
                + self.COMMAND
                + self.onion_address.encode())

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Read the profile address after the Relay command header."""
        validate_bytes(datagram_bytes,
                       label     = 'profile_online',
                       is_length = FieldLength.ONION_ADDRESS)

        try:
            onion_address = datagram_bytes.decode('ascii')
        except UnicodeDecodeError as exc:
            raise ValidationError('Relay profile online command address was not ASCII.') from exc

        try:
            profile_pub_key = OnionPublicKeyProfile.from_onion_address(onion_address)
        except (CheckInputError, ValueError, ValidationError) as exc:
            raise ValidationError('Relay profile online command had an invalid profile address.') from exc

        return cls(profile_pub_key, timestamp)


class DatagramRelayBringProfileOnline(_DatagramRelayProfileOnlineCommand):
    """Ask Relay to bring one registered profile online or keep it online."""
    ONLINE  = True
    COMMAND = RelayCommand.PROFILE_ONLINE


class DatagramRelayTakeProfileOffline(_DatagramRelayProfileOnlineCommand):
    """Ask Relay to take one registered profile offline or keep it offline."""
    ONLINE  = False
    COMMAND = RelayCommand.PROFILE_OFFLINE
