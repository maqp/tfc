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

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import B58Alphabet, CryptoVarLength, DatagramHeader, FieldLength, PublicKeyEncoding, RelayCommand
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import DatagramRelayCommand


class DatagramRelayPartialMLKEM1024X448PublicKey(DatagramRelayCommand):
    """Carry profile-bound partial manual public-key input to the Relay GUI."""

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 contact_pub_key : OnionPublicKeyContact,
                 partial_key     : bytes,
                 encoding        : PublicKeyEncoding | bytes = PublicKeyEncoding.BASE58,
                 timestamp       : O[datetime]               = None,
                 ) -> None:
        """Create partial ML-KEM1024/X448 feedback for one profile-owned contact."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Partial public-key datagram had an invalid profile key.')
        if not isinstance(contact_pub_key, OnionPublicKeyContact):
            raise ValidationError('Partial public-key datagram had an invalid contact key.')

        key_encoding = self._parse_encoding(encoding)
        self._validate_partial_key(partial_key, key_encoding)

        if timestamp is not None and not isinstance(timestamp, datetime):
            raise ValidationError('Partial public-key datagram had an invalid timestamp.')

        self.__profile_pub_key = profile_pub_key
        self.__contact_pub_key = contact_pub_key
        self.__partial_key     = partial_key
        self.__encoding        = key_encoding
        self._timestamp        = timestamp

    @property
    def onion_pub_key_contact(self) -> OnionPublicKeyContact:
        """Return the target contact public key."""
        return self.__contact_pub_key

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns the contact."""
        return self.__profile_pub_key

    @property
    def partial_key(self) -> bytes:
        """Return the partial manual public-key input."""
        return self.__partial_key

    @property
    def encoding(self) -> PublicKeyEncoding:
        """Return the manual public-key encoding marker."""
        return self.__encoding

    def to_txp_rep_bytes(self) -> bytes:
        """Serialize the profile-scoped input for the Transmitter-to-Relay boundary."""
        return (DatagramHeader.RELAY_COMMAND
                + RelayCommand.PARTIAL_PUBLIC_KEY_INPUT
                + self.__profile_pub_key.public_bytes_raw
                + self.__contact_pub_key.serialize()
                + self.__encoding
                + self.__partial_key)

    @classmethod
    def from_txp_rep_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> Self:
        """Parse one exact profile-scoped partial public-key input payload."""
        profile_length = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
        address_length = FieldLength.ONION_ADDRESS
        fixed_length   = profile_length + address_length + FieldLength.ENCODED_BYTE

        validate_bytes(datagram_bytes,
                       label      = 'partial_public_key_input',
                       min_length = fixed_length,
                       max_length = fixed_length + CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)

        profile_bytes, address_bytes, encoding_bytes, partial_key \
            = separate_headers(datagram_bytes, header_length_list=[profile_length,
                                                                   address_length,
                                                                   FieldLength.ENCODED_BYTE])

        try:
            profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
        except ValidationError as exc:
            raise ValidationError('Partial public-key datagram had an invalid OnionPublicKeyProfile.') from exc

        try:
            contact_public_key = OnionPublicKeyContact.from_onion_address_bytes(address_bytes)
        except (CheckInputError, UnicodeError, ValueError, ValidationError) as exc:
            raise ValidationError('Partial public-key datagram had an invalid contact Onion Address.') from exc

        return cls(profile_pub_key, contact_public_key, partial_key, encoding_bytes, timestamp)

    @staticmethod
    def _parse_encoding(encoding: PublicKeyEncoding | bytes) -> PublicKeyEncoding:
        """Return one supported manual public-key encoding marker."""
        try:
            return PublicKeyEncoding(encoding)
        except (TypeError, ValueError) as exc:
            raise ValidationError('Partial public-key datagram had an invalid encoding.') from exc

    @staticmethod
    def _validate_partial_key(partial_key: bytes, encoding: PublicKeyEncoding) -> None:
        """Validate the partial input length and alphabet for its selected encoding."""
        max_length = (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY
                      if encoding is PublicKeyEncoding.BASE32
                      else CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)

        validate_bytes(partial_key, label='partial_public_key', empty_allowed=True, max_length=max_length)

        allowed_characters = (b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ234567 '
                              if encoding is PublicKeyEncoding.BASE32
                              else (B58Alphabet.B58_ALPHABET + ' ').encode('ascii'))
        if any(byte not in allowed_characters for byte in partial_key):
            raise ValidationError('Partial ML-KEM1024/X448 public key contained invalid characters.')
