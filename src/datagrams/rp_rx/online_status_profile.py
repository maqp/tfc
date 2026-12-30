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
from typing import Optional as O

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength
from src.common.utils.encoding import bool_to_bytes, bytes_to_bool, bytes_to_int, int_to_bytes, ts_to_bytes
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes
from src.datagrams.datagram import Datagram


PROFILE_STATUS_PROFILE_ID_LENGTH  = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
PROFILE_STATUS_ONLINE_LENGTH      = FieldLength.ENCODED_BOOLEAN
PROFILE_STATUS_GENERATION_LENGTH  = FieldLength.ENCODED_INTEGER
PROFILE_STATUS_REASON_CODE_LENGTH = FieldLength.ENCODED_BYTE
PROFILE_STATUS_PAYLOAD_LENGTH     = (PROFILE_STATUS_PROFILE_ID_LENGTH
                                     + PROFILE_STATUS_ONLINE_LENGTH
                                     + PROFILE_STATUS_GENERATION_LENGTH
                                     + PROFILE_STATUS_REASON_CODE_LENGTH)

PROFILE_STATUS_MAX_GENERATION  = 2 ** (8 * PROFILE_STATUS_GENERATION_LENGTH) - 1
PROFILE_STATUS_MAX_REASON_CODE = 2 ** (8 * PROFILE_STATUS_REASON_CODE_LENGTH) - 1


class DatagramProfileOnlineStatus(Datagram):
    """Relay-reported profile state keyed by stable public identity/generation."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.PROFILE_STATUS

    def __init__(self,
                 profile_pub_key : OnionPublicKeyProfile,
                 is_online       : bool,
                 generation      : int,
                 reason_code     : int         = 0,
                 timestamp       : O[datetime] = None,
                 ) -> None:
        """Create a status datagram from typed, Relay-observed profile state."""
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Profile status had an invalid OnionPublicKeyProfile.')
        if not isinstance(is_online, bool):
            raise ValidationError('Profile status online value must be boolean.')
        if (not isinstance(generation, int)
                or isinstance(generation, bool)
                or not 0 <= generation <= PROFILE_STATUS_MAX_GENERATION):
            raise ValidationError('Profile status generation must fit its encoded integer field.')
        if (not isinstance(reason_code, int)
                or isinstance(reason_code, bool)
                or not 0 <= reason_code <= PROFILE_STATUS_MAX_REASON_CODE):
            raise ValidationError('Profile status reason code must fit one byte.')
        if not isinstance(timestamp, datetime):
            raise ValidationError('Profile status had an invalid timestamp.')

        self.__profile_id  = profile_pub_key
        self.__is_online   = is_online
        self.__generation  = generation
        self.__reason_code = reason_code
        self._timestamp    = timestamp

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the stable public identity of the observed profile."""
        return self.__profile_id

    @property
    def is_online(self) -> bool:
        """Return True when Relay reports the profile as online."""
        return self.__is_online

    @property
    def generation(self) -> int:
        """Return the generation used to reject stale status observations."""
        return self.__generation

    @property
    def reason_code(self) -> int:
        """Return the Relay-provided status reason code."""
        return self.__reason_code

    def to_txp_rep_bytes(self) -> bytes:
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> 'DatagramProfileOnlineStatus':
        """Reject the unsupported Transmitter-to-Relay direction."""
        raise NotImplementedError

    def to_rep_rxp_bytes(self) -> bytes:
        """Serialize only the typed public identity and Relay-observed status."""
        return (bytes(DatagramHeader.PROFILE_STATUS)
                + ts_to_bytes(self.ts)
                + self.__profile_id.public_bytes_raw
                + bool_to_bytes(self.__is_online)
                + int_to_bytes(self.__generation)
                + bytes([self.__reason_code]))

    @classmethod
    def from_rep_rxp_bytes(cls,
                           timestamp      : datetime,
                           datagram_bytes : bytes,
                           ) -> 'DatagramProfileOnlineStatus':
        """Parse one exact profile status payload from the untrusted Relay link."""
        validate_bytes(datagram_bytes, is_length=PROFILE_STATUS_PAYLOAD_LENGTH, label='profile_status')
        profile_bytes, online_bytes, generation_bytes, reason_bytes \
            = separate_headers(datagram_bytes, header_length_list=[PROFILE_STATUS_PROFILE_ID_LENGTH,
                                                                   PROFILE_STATUS_ONLINE_LENGTH,
                                                                   PROFILE_STATUS_GENERATION_LENGTH])

        # Accept only 0x00 and 0x01 as online status bytes.
        if online_bytes not in (b'\x00', b'\x01'):
            raise ValidationError('Profile status online byte is invalid.')

        return cls(OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes)),
                   bytes_to_bool(online_bytes),
                   bytes_to_int(generation_bytes),
                   reason_bytes[0],
                   timestamp)
