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
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, FieldLength, RelayCommand
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes, validate_onion_addr
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayDiffComparisonAddress(DatagramRelayCommand):
    """Carry profile-bound address input requiring Relay-side typo comparison."""

    def __init__(self,
                 profile_pub_key       : OnionPublicKeyProfile,
                 invalid_onion_address : str,
                 timestamp             : O[datetime] = None,
                 ) -> None:
        """Create comparison input for one local profile."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Address-comparison datagram had an invalid OnionPublicKeyProfile.')

        self._validate_invalid_onion_address(invalid_onion_address)

        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Address-comparison datagram had an invalid timestamp.')

        self.__invalid_onion_address = invalid_onion_address
        self.__profile_id            = profile_pub_key
        self._timestamp              = timestamp

    @property
    def invalid_onion_address(self) -> str:
        """Return the invalid onion address string."""
        return self.__invalid_onion_address

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile used for the comparison."""
        return self.__profile_id

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the profile-scoped comparison input for Relay."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.CHECK_ACCOUNT_INPUT
                + self.__profile_id.public_bytes_raw
                + self.__invalid_onion_address.encode('ascii'))

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact profile-scoped address-comparison payload."""
        profile_length = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        payload_length = profile_length + FieldLength.ONION_ADDRESS
        validate_bytes(datagram_bytes, label='address_comparison', is_length=payload_length)

        profile_bytes, invalid_address_bytes = separate_header(datagram_bytes, profile_length)

        try:
            profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
        except ValidationError as exc:
            raise ValidationError('Address-comparison datagram had an invalid OnionPublicKeyProfile.') from exc

        try:
            invalid_onion_address = invalid_address_bytes.decode('ascii')
        except UnicodeDecodeError as exc:
            raise ValidationError('Address-comparison datagram contained a non-ASCII address.') from exc

        return cls(profile_pub_key       = profile_pub_key,
                   invalid_onion_address = invalid_onion_address,
                   timestamp             = timestamp)

    @staticmethod
    def _validate_invalid_onion_address(invalid_onion_address: str) -> None:
        """Require a structurally plausible address whose format needs Relay-side comparison."""
        if not isinstance(invalid_onion_address, str):
            raise ValidationError('Address-comparison datagram had an invalid address type.')

        try:
            validate_onion_addr(invalid_onion_address)
        except CheckInputError:
            return
        except ValidationError as exc:
            raise ValidationError('Address-comparison datagram had an invalid address shape.') from exc

        raise ValidationError('Address-comparison datagram received an address that did not require comparison.')
