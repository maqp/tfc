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

Define the profile-scoped command that clears manual public-key input on Relay.
"""

from datetime import datetime
from typing import Optional as O, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, PublicKeyEncoding, RelayCommand
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayClearPublicKeyInput(DatagramRelayCommand):
    """Clear Relay feedback state for one profile/contact key entry."""

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 contact_pub_key : OnionPublicKeyContact,
                 encoding        : PublicKeyEncoding | bytes = PublicKeyEncoding.BASE32,
                 timestamp       : O[datetime]               = None,
                 ) -> None:
        """Create a clear command for one profile-owned contact key input."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Public-key input clear command had an invalid profile key.')
        if not isinstance(contact_pub_key, OnionPublicKeyContact):
            raise ValidationError('Public-key input clear command had an invalid contact key.')
        try:
            key_encoding = PublicKeyEncoding(encoding)
        except (TypeError, ValueError) as exc:
            raise ValidationError('Public-key input clear command had an invalid encoding.') from exc
        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Public-key input clear command had an invalid timestamp.')

        self.__profile_pub_key = profile_pub_key
        self.__contact_pub_key = contact_pub_key
        self.__encoding = key_encoding
        self._timestamp = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the profile public key that scopes the cleared input."""
        return self.__profile_pub_key

    @property
    def contact_pub_key(self) -> OnionPublicKeyContact:
        """Return the contact public key whose input is cleared."""
        return self.__contact_pub_key

    @property
    def encoding(self) -> PublicKeyEncoding:
        """Return the manual public-key encoding whose input is cleared."""
        return self.__encoding

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the profile-scoped clear command for Relay."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.CLEAR_PUBLIC_KEY_INPUT
                + self.__profile_pub_key.public_bytes_raw
                + self.__contact_pub_key.public_bytes_raw
                + self.__encoding)

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact encoding-aware clear-command payload."""
        identity_length = 2 * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        validate_bytes(datagram_bytes,
                       label      = 'public_key_input_clear',
                       min_length = identity_length + 1,
                       max_length = identity_length + 1)

        identity_bytes = datagram_bytes[:identity_length]
        try:
            encoding = PublicKeyEncoding(datagram_bytes[identity_length:])
        except ValueError as exc:
            raise ValidationError('Public-key input clear command had an invalid encoding.') from exc

        profile_bytes = identity_bytes[:CryptoVarLength.ONION_SERVICE_PUBLIC_KEY]
        contact_bytes = identity_bytes[CryptoVarLength.ONION_SERVICE_PUBLIC_KEY:]
        return cls(OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes)),
                   OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(contact_bytes)),
                   encoding,
                   timestamp)
