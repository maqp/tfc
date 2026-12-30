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

import base64

from datetime import datetime
from typing import Optional as O, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.hybrid_key_exchange import HybridPublicKey
from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMPublicKey
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PubKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DatagramHeader, DatagramTypeHR, FieldLength, MLKEMKeyMaterialType
from src.common.utils.encoding import bool_to_bytes, bytes_to_bool
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes, validate_ml_kem_key_material
from src.datagrams.datagram import DatagramUser


class DatagramHybridPublicKey(DatagramUser):
    """Carry hybrid X448 and ML-KEM key material for one profile-owned contact."""

    DATAGRAM_TYPE_HR = DatagramTypeHR.HYBRID_PUBLIC_KEY

    def __init__(self,
                 onion_pub_key_contact : 'OnionPublicKeyContact',
                 x448_public_key_user  : X448PubKey,
                 ml_kem_key_material   : MLKEMPublicKey | bytes,
                 is_new_key_exchange   : bool                     = True,
                 timestamp             : O[datetime]              = None,
                 profile_pub_key       : O[OnionPublicKeyProfile] = None,
                 ) -> None:
        """Create new hybrid public-key datagram object."""
        ml_kem_material = self._ml_kem_key_bytes(ml_kem_key_material)

        self.__hybrid_public_key = HybridPublicKey(ml_kem_type     = MLKEMKeyMaterialType(ml_kem_material[:1]),
                                                   ml_kem_value    = ml_kem_material[1:],
                                                   x448_public_key = x448_public_key_user)

        self.__onion_pub_key_contact = onion_pub_key_contact
        self.__is_new_key_exchange   = is_new_key_exchange
        self._timestamp              = timestamp
        self.__profile_id            = profile_pub_key

    @property
    def pub_key_contact(self) -> 'OnionPublicKeyContact':
        """Return the Onion Service public key of the contact."""
        return self.__onion_pub_key_contact

    @property
    def x448_public_key(self) -> X448PubKey:
        """Return the X448 public key."""
        return self.__hybrid_public_key.x448_public_key

    @property
    def ml_kem_key_material(self) -> bytes:
        """Return the typed ML-KEM key material."""
        return self.__hybrid_public_key.ml_kem_type.value + self.__hybrid_public_key.ml_kem_value

    @property
    def is_new_key_exchange(self) -> bool:
        """Return True when the public key belongs to an initial key exchange."""
        return self.__is_new_key_exchange

    @property
    def profile_pub_key(self) -> O[OnionPublicKeyProfile]:
        """Return the profile ID."""
        return self.__profile_id

    @property
    def hybrid_public_key_bytes(self) -> bytes:
        """Return the typed manual hybrid public-key bytes."""
        return self.__hybrid_public_key.serialize()

    def to_txp_rep_bytes(self) -> bytes:
        """Serializes the datagram for transport from Transmitter Program to Relay Program."""
        if self.__profile_id is None:
            raise ValidationError('Hybrid public-key datagram had no profile key.')

        return (DatagramHeader.HYBRID_PUBLIC_KEY
                + self.__profile_id.public_bytes_raw
                + self.__onion_pub_key_contact.serialize()
                + bool_to_bytes(self.__is_new_key_exchange)
                + self.hybrid_public_key_bytes)

    @classmethod
    def from_txp_rep_bytes(cls, timestamp: datetime, datagram_bytes: bytes) -> Self:
        """Deserializes the datagram from `Transmitter Program to Relay Program` bytes."""
        base_length = CompoundFieldLength.HYBRID_PUBLIC_KEY_DATAGRAM
        profile_end = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY

        validate_bytes(datagram_bytes, is_length=profile_end + base_length)
        profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(datagram_bytes[:profile_end]))
        datagram_bytes  = datagram_bytes[profile_end:]

        enc_contact_address, is_new_key_exchange_byte, hybrid_bytes \
            = separate_headers(datagram_bytes, header_length_list=[FieldLength.ONION_ADDRESS,
                                                                   FieldLength.ENCODED_BOOLEAN])

        onion_pub_key = OnionPublicKeyContact.from_onion_address_bytes(enc_contact_address)
        public_key    = HybridPublicKey.from_bytes(hybrid_bytes)

        return cls(onion_pub_key,
                   public_key.x448_public_key,
                   public_key.ml_kem_type.value + public_key.ml_kem_value,
                   bytes_to_bool(is_new_key_exchange_byte),
                   timestamp,
                   profile_pub_key)


    def to_server_b85(self) -> bytes:
        """Serializes the datagram for transport from Flask server to Requests client."""
        payload_enc = base64.b85encode(self.__onion_pub_key_contact.serialize()
                                       + bool_to_bytes(self.__is_new_key_exchange)
                                       + self.hybrid_public_key_bytes)

        return DatagramHeader.HYBRID_PUBLIC_KEY + payload_enc

    @classmethod
    def from_server_b85(cls, timestamp: datetime, b85_data: bytes) -> Self:
        """Deserializes the datagram from `Flask server to Requests client` bytes."""
        datagram_bytes = base64.b85decode(b85_data)
        validate_bytes(datagram_bytes, is_length=CompoundFieldLength.HYBRID_PUBLIC_KEY_DATAGRAM)

        enc_contact_address, is_new_key_exchange_byte, hybrid_bytes \
            = separate_headers(datagram_bytes, header_length_list=[FieldLength.ONION_ADDRESS,
                                                                   FieldLength.ENCODED_BOOLEAN])

        onion_pub_key = OnionPublicKeyContact.from_onion_address_bytes(enc_contact_address)
        public_key    = HybridPublicKey.from_bytes(hybrid_bytes)
        return cls(onion_pub_key,
                   public_key.x448_public_key,
                   public_key.ml_kem_type.value + public_key.ml_kem_value,
                   bytes_to_bool(is_new_key_exchange_byte),
                   timestamp)

    @staticmethod
    def _ml_kem_key_bytes(ml_kem_key_material: MLKEMPublicKey | bytes) -> bytes:
        """Return typed ML-KEM key material bytes."""
        if isinstance(ml_kem_key_material, MLKEMPublicKey):
            return MLKEMKeyMaterialType.PUBLIC_KEY + ml_kem_key_material.public_bytes

        validate_ml_kem_key_material(ml_kem_key_material)
        if ml_kem_key_material[:1] == MLKEMKeyMaterialType.PUBLIC_KEY:
            MLKEMPublicKey.from_public_bytes(ml_kem_key_material[1:])
        return ml_kem_key_material
