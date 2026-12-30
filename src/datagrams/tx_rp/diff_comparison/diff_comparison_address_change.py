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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, FieldLength, OnionAddress, RelayCommand
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayDiffComparisonAddressChange(DatagramRelayCommand):
    """Carry profile-bound partial replacement-account input to the Relay GUI."""

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 partial_address : bytes,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Create partial TFC-account feedback for one local profile."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Address-change comparison datagram had an invalid OnionPublicKeyProfile.')

        validate_bytes(partial_address,
                       label         = 'address_change_input',
                       empty_allowed = True,
                       max_length    = FieldLength.ONION_ADDRESS)
        allowed_characters = OnionAddress.CHARSET.encode('ascii')
        if any(byte not in allowed_characters for byte in partial_address):
            raise ValidationError('Address-change input contained non-base32 characters.')

        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Address-change comparison datagram had an invalid timestamp.')

        self.__profile_id      = profile_pub_key
        self.__partial_address = partial_address
        self._timestamp        = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile whose replacement-account field is being edited."""
        return self.__profile_id

    @property
    def partial_address(self) -> bytes:
        """Return the partial replacement-account input."""
        return self.__partial_address

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the profile-scoped input for the Transmitter-to-Relay boundary."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.CHECK_ACCOUNT_CHANGE_INPUT
                + self.__profile_id.public_bytes_raw
                + self.__partial_address)

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact profile-scoped partial replacement-account payload."""
        profile_length = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        validate_bytes(datagram_bytes,
                       label      = 'address_change_input',
                       min_length = profile_length,
                       max_length = profile_length + FieldLength.ONION_ADDRESS)

        profile_bytes, partial_address = separate_header(datagram_bytes, profile_length)

        try:
            profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
        except ValidationError as exc:
            raise ValidationError('Address-change comparison datagram had an invalid OnionPublicKeyProfile.') from exc

        return cls(profile_pub_key, partial_address, timestamp)
