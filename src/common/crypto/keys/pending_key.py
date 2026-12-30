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

from enum import IntEnum

from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMPrivateKey
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import MLKEMSharedKey
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import B58Alphabet, CryptoVarLength, FieldLength, KeyLength, OnionAddress, PublicKeyEncoding
from src.common.utils.encoding import b58decode, bool_to_bytes, bytes_to_bool
from src.common.utils.strings import separate_headers
from src.common.utils.validators import validate_bytes, validate_ml_kem_key_material, validate_type


class PendingKeyState(IntEnum):
    """Identify retained state within the ML-KEM-1024-X448 exchange."""
    RECEIVED_PUBLIC_KEY = 1
    PUBLIC_KEY_INPUT    = 2
    LOCAL_EXCHANGE      = 3


PENDING_KEY_COMMON_LENGTH = (2 * FieldLength.ONION_ADDRESS
                             + FieldLength.ENCODED_BYTE
                             + FieldLength.ENCODED_BOOLEAN)

PENDING_HYBRID_RECORD_LENGTH = (PENDING_KEY_COMMON_LENGTH
                                + CryptoVarLength.ENCODED_B58_PUB_KEY
                                + CryptoVarLength.ML_KEM_KEY_MATERIAL)

PENDING_PARTIAL_RECORD_LENGTH = (PENDING_KEY_COMMON_LENGTH
                                 + FieldLength.ENCODED_BYTE
                                 + CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)

PENDING_LOCAL_RECORD_LENGTH = (PENDING_PARTIAL_RECORD_LENGTH
                               + FieldLength.ENCODED_BOOLEAN
                               + KeyLength.X448_PRIVATE_KEY
                               + CryptoVarLength.ML_KEM_PRIVATE_KEY
                               + CryptoVarLength.ML_KEM_KEY_MATERIAL
                               + KeyLength.SYMMETRIC_KEY)

MIN_PENDING_KEY_RECORD_LENGTH = min(PENDING_HYBRID_RECORD_LENGTH,
                                    PENDING_PARTIAL_RECORD_LENGTH,
                                    PENDING_LOCAL_RECORD_LENGTH)


class PendingKey:
    """Retain a profile-owned hybrid exchange that has not completed.

    Received material contains both the X448 component and typed ML-KEM
    material. Manual input stays unparsed, even when its prefix contains
    a complete X448 component. Local exchange state also retains the
    private material needed to resume after restarting Transmitter.
    """

    __slots__ = ('__address',
                 '__record_state',
                 '__x448_public_key',
                 '__public_key_input',
                 '__profile_pub_key',
                 '__ml_kem_key_material',
                 '__encoding',
                 '__x448_private_key',
                 '__ml_kem_private_key',
                 '__local_ml_kem_key_material',
                 '__ml_kem_shared_secret',
                 '__use_user_pubkey_and_contact_ct',
                 '__is_new_key_exchange')

    def __init__(self,
                 address                        : str,
                 record_state                   : PendingKeyState,
                 x448_public_key                : str,
                 profile_pub_key                : OnionPublicKeyProfile,
                 ml_kem_key_material            : bytes = b'',
                 encoding                       : bytes = bytes(PublicKeyEncoding.BASE58),
                 x448_private_key               : bytes = b'',
                 ml_kem_private_key             : bytes = b'',
                 local_ml_kem_key_material      : bytes = b'',
                 ml_kem_shared_secret           : bytes = b'',
                 use_user_pubkey_and_contact_ct : bool  = True,
                 is_new_key_exchange            : bool  = True,
                 public_key_input               : str   = '',
                 ) -> None:
        """Create and validate one pending key-exchange record."""
        validate_type(label='record_state',                   purported_type=record_state,                   expected_type=PendingKeyState)
        validate_type(label='profile_pub_key',                purported_type=profile_pub_key,                expected_type=OnionPublicKeyProfile)
        validate_type(label='use_user_pubkey_and_contact_ct', purported_type=use_user_pubkey_and_contact_ct, expected_type=bool)
        validate_type(label='is_new_key_exchange',            purported_type=is_new_key_exchange,            expected_type=bool)

        self.validate_address(address)
        self._validate_encoding(encoding)

        if record_state is PendingKeyState.RECEIVED_PUBLIC_KEY:
            self._validate_x448_public_key(x448_public_key)
            if public_key_input != '':
                raise ValidationError('Received hybrid material cannot contain manual public-key input.')
        else:
            self._validate_partial_public_key(public_key_input, encoding)
            if x448_public_key != '':
                raise ValidationError('Manual public-key input cannot contain a parsed X448 component.')

        if record_state is PendingKeyState.RECEIVED_PUBLIC_KEY:
            validate_ml_kem_key_material(ml_kem_key_material)
            self._validate_no_local_state(x448_private_key, ml_kem_private_key, local_ml_kem_key_material, ml_kem_shared_secret)

        elif record_state is PendingKeyState.PUBLIC_KEY_INPUT:
            self.validate_empty_bytes('ML-KEM key material', ml_kem_key_material)
            self._validate_no_local_state(x448_private_key, ml_kem_private_key, local_ml_kem_key_material, ml_kem_shared_secret)

        else:
            self.validate_empty_bytes('ML-KEM key material', ml_kem_key_material)
            self._validate_local_state(x448_private_key, ml_kem_private_key, local_ml_kem_key_material, ml_kem_shared_secret)

        self.__address                        = address
        self.__record_state                   = record_state
        self.__x448_public_key                = x448_public_key
        self.__public_key_input               = public_key_input
        self.__profile_pub_key                = profile_pub_key
        self.__ml_kem_key_material            = ml_kem_key_material
        self.__encoding                       = encoding
        self.__x448_private_key               = x448_private_key
        self.__ml_kem_private_key             = ml_kem_private_key
        self.__local_ml_kem_key_material      = local_ml_kem_key_material
        self.__ml_kem_shared_secret           = ml_kem_shared_secret
        self.__use_user_pubkey_and_contact_ct = use_user_pubkey_and_contact_ct
        self.__is_new_key_exchange            = is_new_key_exchange

    def __eq__(self, other: object) -> bool:
        """Return True when two pending records contain identical state."""
        return isinstance(other, PendingKey) and self._state == other._state

    def __hash__(self) -> int:
        """Hash the complete immutable pending-record state."""
        return hash(self._state)

    @property
    def _state(self) -> tuple[object, ...]:
        """Return the complete state used for value equality and hashing."""
        return (self.address,
                self.record_state,
                self.x448_public_key,
                self.public_key_input,
                self.profile_pub_key,
                self.ml_kem_key_material,
                self.encoding,
                self.x448_private_key,
                self.ml_kem_private_key,
                self.local_ml_kem_key_material,
                self.ml_kem_shared_secret,
                self.use_user_pubkey_and_contact_ct,
                self.is_new_key_exchange)

    @property
    def address(self) -> str:
        """Return the contact's Onion Service address."""
        return self.__address

    @property
    def record_state(self) -> PendingKeyState:
        """Return which state this unfinished hybrid exchange retains."""
        return self.__record_state

    @property
    def x448_public_key(self) -> str:
        """Return the received hybrid key's Base58 X448 component, if present."""
        return self.__x448_public_key

    @property
    def public_key_input(self) -> str:
        """Return unparsed manual hybrid-key input, if present."""
        return self.__public_key_input

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the profile that owns this pending exchange."""
        return self.__profile_pub_key

    @property
    def ml_kem_key_material(self) -> bytes:
        """Return received typed ML-KEM key material, if present."""
        return self.__ml_kem_key_material

    @property
    def encoding(self) -> bytes:
        """Return the manual public-key input encoding."""
        return self.__encoding

    @property
    def x448_private_key(self) -> bytes:
        """Return retained local X448 private material, if present."""
        return self.__x448_private_key

    @property
    def ml_kem_private_key(self) -> bytes:
        """Return retained local ML-KEM private material, if present."""
        return self.__ml_kem_private_key

    @property
    def local_ml_kem_key_material(self) -> bytes:
        """Return retained local typed ML-KEM key material, if present."""
        return self.__local_ml_kem_key_material

    @property
    def ml_kem_shared_secret(self) -> bytes:
        """Return the retained ML-KEM shared secret, if present."""
        return self.__ml_kem_shared_secret

    @property
    def use_user_pubkey_and_contact_ct(self) -> bool:
        """Return which local hybrid exchange role is retained."""
        return self.__use_user_pubkey_and_contact_ct

    @property
    def is_new_key_exchange(self) -> bool:
        """Return whether this exchange creates rather than replaces keys."""
        return self.__is_new_key_exchange


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Construction                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    @classmethod
    def from_hybrid_public_key(cls,
                               address             : str,
                               x448_public_key     : str,
                               ml_kem_key_material : bytes,
                               profile_pub_key     : OnionPublicKeyProfile,
                               is_new_key_exchange : bool = True,
                               ) -> 'PendingKey':
        """Create pending state for received typed MLKEM1024-X448 material."""
        return cls(address             = address,
                   record_state        = PendingKeyState.RECEIVED_PUBLIC_KEY,
                   x448_public_key     = x448_public_key,
                   profile_pub_key     = profile_pub_key,
                   ml_kem_key_material = ml_kem_key_material,
                   is_new_key_exchange = is_new_key_exchange)

    @classmethod
    def from_partial_public_key(cls,
                                address             : str,
                                public_key_text     : str,
                                encoding            : bytes,
                                profile_pub_key     : OnionPublicKeyProfile,
                                is_new_key_exchange : bool = True,
                                ) -> 'PendingKey':
        """Create pending state for interrupted manual hybrid-key input."""
        return cls(address             = address,
                   record_state        = PendingKeyState.PUBLIC_KEY_INPUT,
                   x448_public_key     = '',
                   public_key_input    = public_key_text,
                   profile_pub_key     = profile_pub_key,
                   encoding            = encoding,
                   is_new_key_exchange = is_new_key_exchange)

    @classmethod
    def from_local_hybrid_state(cls,
                                address                        : str,
                                public_key_text                : str,
                                encoding                       : bytes,
                                x448_private_key               : bytes,
                                ml_kem_private_key             : bytes,
                                local_ml_kem_key_material      : bytes,
                                use_user_pubkey_and_contact_ct : bool,
                                profile_pub_key                : OnionPublicKeyProfile,
                                ml_kem_shared_secret           : bytes = b'',
                                is_new_key_exchange            : bool  = True,
                                ) -> 'PendingKey':
        """Create pending state containing an unfinished local hybrid exchange."""
        return cls(address                        = address,
                   record_state                   = PendingKeyState.LOCAL_EXCHANGE,
                   x448_public_key                = '',
                   public_key_input               = public_key_text,
                   profile_pub_key                = profile_pub_key,
                   encoding                       = encoding,
                   x448_private_key               = x448_private_key,
                   ml_kem_private_key             = ml_kem_private_key,
                   local_ml_kem_key_material      = local_ml_kem_key_material,
                   ml_kem_shared_secret           = ml_kem_shared_secret,
                   use_user_pubkey_and_contact_ct = use_user_pubkey_and_contact_ct,
                   is_new_key_exchange            = is_new_key_exchange)

    def with_partial_public_key(self, public_key_text: str, encoding: bytes) -> 'PendingKey':
        """Return local hybrid state with updated manual public-key input."""
        if self.record_state is not PendingKeyState.LOCAL_EXCHANGE:
            raise ValidationError('Only local hybrid state can retain private keys while updating public input.')
        return type(self)(address                        = self.address,
                          record_state                   = self.record_state,
                          x448_public_key                = '',
                          public_key_input               = public_key_text,
                          profile_pub_key                = self.profile_pub_key,
                          ml_kem_key_material            = self.ml_kem_key_material,
                          encoding                       = encoding,
                          x448_private_key               = self.x448_private_key,
                          ml_kem_private_key             = self.ml_kem_private_key,
                          local_ml_kem_key_material      = self.local_ml_kem_key_material,
                          ml_kem_shared_secret           = self.ml_kem_shared_secret,
                          use_user_pubkey_and_contact_ct = self.use_user_pubkey_and_contact_ct,
                          is_new_key_exchange            = self.is_new_key_exchange)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Identity                                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def conversation_id(self) -> WindowUID:
        """Return the conversation identifier used as the database dictionary key."""
        return WindowUID.for_profile_contact(
            self.profile_pub_key,
            OnionPublicKeyContact.from_onion_address(self.address))

    @property
    def is_local_hybrid_state(self) -> bool:
        """Return whether this record retains unfinished local private state."""
        return self.record_state is PendingKeyState.LOCAL_EXCHANGE


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Serialization                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def serialize(self) -> bytes:
        """Serialize this key as one variable-length pending-key record."""
        common = (self.profile_pub_key.onion_address.encode('ascii')
                  + self.address.encode('ascii')
                  + bytes([self.record_state.value])
                  + bool_to_bytes(self.is_new_key_exchange))

        if self.record_state is PendingKeyState.LOCAL_EXCHANGE:
            partial_key = self.public_key_input.encode('ascii').ljust(CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
            serialized  = (common
                           + self.encoding
                           + partial_key
                           + bool_to_bytes(self.use_user_pubkey_and_contact_ct)
                           + self.x448_private_key
                           + self.ml_kem_private_key
                           + self.local_ml_kem_key_material
                           + self._serialize_optional_ml_kem_shared_secret())

        elif self.record_state is PendingKeyState.PUBLIC_KEY_INPUT:
            partial_key = self.public_key_input.encode('ascii').ljust(CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
            serialized  = common + self.encoding + partial_key

        else:
            x448_public_key = self.x448_public_key.encode('ascii').ljust(CryptoVarLength.ENCODED_B58_PUB_KEY)
            serialized      = common + x448_public_key + self.ml_kem_key_material

        validate_bytes(serialized, is_length=self.serialized_length(serialized))
        return serialized

    def _serialize_optional_ml_kem_shared_secret(self) -> bytes:
        """Serialize an absent shared secret as fixed-width zero padding."""
        if self.ml_kem_shared_secret == b'':
            return bytes(KeyLength.SYMMETRIC_KEY)
        return self.ml_kem_shared_secret

    @classmethod
    def serialized_length(cls, serialized: bytes) -> int:
        """Return the complete record length declared by its retained state."""
        validate_bytes(serialized, min_length=PENDING_KEY_COMMON_LENGTH)
        state_offset = 2 * FieldLength.ONION_ADDRESS
        record_state = cls._decode_record_state(serialized[state_offset:state_offset + FieldLength.ENCODED_BYTE])

        if record_state is PendingKeyState.RECEIVED_PUBLIC_KEY:
            return PENDING_HYBRID_RECORD_LENGTH
        if record_state is PendingKeyState.PUBLIC_KEY_INPUT:
            return PENDING_PARTIAL_RECORD_LENGTH
        return PENDING_LOCAL_RECORD_LENGTH

    @classmethod
    def deserialize(cls, serialized: bytes) -> 'PendingKey':
        """Parse and validate one complete pending-key record."""
        validate_bytes(serialized, is_length=cls.serialized_length(serialized))

        profile_bytes, address_bytes, state_bytes, is_new_bytes, payload \
            = separate_headers(serialized,
                               [FieldLength.ONION_ADDRESS,
                                FieldLength.ONION_ADDRESS,
                                FieldLength.ENCODED_BYTE,
                                FieldLength.ENCODED_BOOLEAN])

        profile_pub_key     = cls._decode_profile_id(profile_bytes)
        address             = cls._decode_address(address_bytes)
        record_state        = cls._decode_record_state(state_bytes)
        is_new_key_exchange = bytes_to_bool(is_new_bytes)

        if record_state is PendingKeyState.LOCAL_EXCHANGE:
            return cls._deserialize_local_state(profile_pub_key, address, payload, is_new_key_exchange)
        if record_state is PendingKeyState.PUBLIC_KEY_INPUT:
            return cls._deserialize_partial_key(profile_pub_key, address, payload, is_new_key_exchange)

        x448_bytes, ml_kem_key_material = separate_headers(payload, [CryptoVarLength.ENCODED_B58_PUB_KEY])
        return cls(address             = address,
                   record_state        = record_state,
                   x448_public_key     = cls._decode_x448_public_key(x448_bytes),
                   profile_pub_key     = profile_pub_key,
                   ml_kem_key_material = ml_kem_key_material,
                   is_new_key_exchange = is_new_key_exchange)

    @classmethod
    def _deserialize_partial_key(cls,
                                 profile_pub_key     : OnionPublicKeyProfile,
                                 address             : str,
                                 payload             : bytes,
                                 is_new_key_exchange : bool,
                                 ) -> 'PendingKey':
        """Parse interrupted manual public-key input from a record payload."""
        encoding, public_key_bytes = separate_headers(payload, [FieldLength.ENCODED_BYTE])
        return cls.from_partial_public_key(address,
                                           cls._decode_partial_public_key(public_key_bytes, encoding),
                                           encoding,
                                           profile_pub_key,
                                           is_new_key_exchange)

    @classmethod
    def _deserialize_local_state(cls,
                                 profile_pub_key     : OnionPublicKeyProfile,
                                 address             : str,
                                 payload             : bytes,
                                 is_new_key_exchange : bool,
                                 ) -> 'PendingKey':
        """Parse unfinished local hybrid state from a record payload."""
        (encoding, public_key_bytes, use_role_bytes, x448_private_key,
         ml_kem_private_key, local_ml_kem_key_material, ml_kem_shared_secret) \
            = separate_headers(payload, header_length_list=[FieldLength.ENCODED_BYTE,
                                                            CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY,
                                                            FieldLength.ENCODED_BOOLEAN,
                                                            KeyLength.X448_PRIVATE_KEY,
                                                            CryptoVarLength.ML_KEM_PRIVATE_KEY,
                                                            CryptoVarLength.ML_KEM_KEY_MATERIAL])

        return cls.from_local_hybrid_state(
            address                        = address,
            public_key_text                = cls._decode_partial_public_key(public_key_bytes, encoding),
            encoding                       = encoding,
            x448_private_key               = x448_private_key,
            ml_kem_private_key             = ml_kem_private_key,
            local_ml_kem_key_material      = local_ml_kem_key_material,
            use_user_pubkey_and_contact_ct = bytes_to_bool(use_role_bytes),
            profile_pub_key                = profile_pub_key,
            ml_kem_shared_secret           = cls._decode_optional_ml_kem_shared_secret(ml_kem_shared_secret),
            is_new_key_exchange            = is_new_key_exchange)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                 Decoding                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _decode_profile_id(profile_bytes: bytes) -> OnionPublicKeyProfile:
        """Decode a stored profile onion address into its stable identity."""
        try:
            return OnionPublicKeyProfile.from_onion_address(profile_bytes.decode('ascii'))
        except (UnicodeDecodeError, ValidationError) as exc:
            raise ValidationError('Invalid pending-key profile address.') from exc

    @staticmethod
    def _decode_address(address_bytes: bytes) -> str:
        """Decode and validate a stored contact onion address."""
        try:
            address = address_bytes.decode('ascii')
            PendingKey.validate_address(address)
        except (UnicodeDecodeError, ValidationError) as exc:
            raise ValidationError('Invalid pending-key contact address.') from exc
        return address

    @staticmethod
    def _decode_record_state(state_bytes: bytes) -> PendingKeyState:
        """Decode the one-byte marker for retained hybrid exchange state."""
        validate_bytes(state_bytes, is_length=FieldLength.ENCODED_BYTE)
        try:
            return PendingKeyState(state_bytes[0])
        except ValueError as exc:
            raise ValidationError('Invalid pending-key record state.') from exc

    @staticmethod
    def _decode_x448_public_key(x448_public_key: bytes) -> str:
        """Decode Base58 X448 text from its fixed-width storage field."""
        validate_bytes(x448_public_key, is_length=CryptoVarLength.ENCODED_B58_PUB_KEY)
        key_text = PendingKey._decode_space_padded_ascii(x448_public_key, 'pending X448 public key')
        PendingKey._validate_x448_public_key(key_text)
        return key_text

    @staticmethod
    def _decode_partial_public_key(public_key_text: bytes, encoding: bytes) -> str:
        """Decode partial hybrid key text from its fixed-width storage field."""
        validate_bytes(public_key_text, is_length=CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
        key_text = PendingKey._decode_space_padded_ascii(public_key_text, 'pending hybrid public key')
        PendingKey._validate_partial_public_key(key_text, encoding)
        return key_text

    @staticmethod
    def _decode_space_padded_ascii(padded_text: bytes, label: str) -> str:
        """Remove only the trailing spaces defined by a fixed-width field."""
        try:
            decoded_text = padded_text.decode('ascii')
        except UnicodeDecodeError as exc:
            raise ValidationError(f'Invalid {label} encoding.') from exc

        content_end = len(decoded_text)
        while content_end and decoded_text[content_end - 1] == ' ':
            content_end -= 1
        return decoded_text[:content_end]

    @staticmethod
    def _decode_optional_ml_kem_shared_secret(ml_kem_shared_secret: bytes) -> bytes:
        """Decode a zero-padded optional shared secret."""
        validate_bytes(ml_kem_shared_secret,
                       label     = 'pending ML-KEM shared secret',
                       is_length = KeyLength.SYMMETRIC_KEY)
        if ml_kem_shared_secret == bytes(KeyLength.SYMMETRIC_KEY):
            return b''
        MLKEMSharedKey(ml_kem_shared_secret)
        return ml_kem_shared_secret


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Validation                                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def validate_address(address: str) -> None:
        """Check the length and alphabet of a lowercase 56-character TFC address."""
        if not isinstance(address, str):
            raise ValidationError('Pending-key address must be text.')
        if len(address) != FieldLength.ONION_ADDRESS:
            raise ValidationError('Invalid pending-key address length.')
        if any(char not in OnionAddress.CHARSET for char in address):
            raise ValidationError('Invalid pending-key address character.')

    @staticmethod
    def _validate_encoding(encoding: bytes) -> None:
        """Validate a one-byte manual public-key encoding marker."""
        validate_bytes(encoding,
                       label     = 'pending public-key input encoding',
                       is_length = FieldLength.ENCODED_BYTE)
        if encoding not in (PublicKeyEncoding.BASE58, PublicKeyEncoding.BASE32):
            raise ValidationError('Invalid pending public-key input encoding.')

    @staticmethod
    def _validate_x448_public_key(x448_public_key: str) -> None:
        """Check Base58 X448 public-key text for valid characters, spacing, and key data."""
        if not isinstance(x448_public_key, str):
            raise ValidationError('Pending X448 public key must be text.')

        allowed_chars = set(B58Alphabet.B58_ALPHABET) | {' '}

        if len(x448_public_key) > CryptoVarLength.ENCODED_B58_PUB_KEY:
            raise ValidationError('Invalid pending X448 public-key length.')
        if any(char not in allowed_chars for char in x448_public_key):
            raise ValidationError('Invalid pending X448 public-key character.')
        if x448_public_key.startswith(' ') or x448_public_key.endswith(' '):
            raise ValidationError('Pending X448 public key must not have edge whitespace.')

        try:
            public_key_bytes = b58decode(x448_public_key, public_key=True)
        except ValueError as exc:
            raise ValidationError('Invalid pending X448 public-key encoding.') from exc
        X448PubKey.validate_public_bytes(public_key_bytes)

    @staticmethod
    def _validate_partial_public_key(public_key_text: str, encoding: bytes) -> None:
        """Check the length, characters, and spacing of partial hybrid public-key text."""
        if not isinstance(public_key_text, str):
            raise ValidationError('Pending hybrid public key must be text.')

        allowed_chars = PendingKey._partial_public_key_allowed_chars(encoding)
        max_length    = PendingKey._partial_public_key_max_length(encoding)

        if len(public_key_text) > max_length:
            raise ValidationError('Invalid pending public-key input length.')

        if any(char not in allowed_chars for char in public_key_text):
            raise ValidationError('Invalid pending public-key input character.')

        if public_key_text.startswith(' ') or public_key_text.endswith(' '):
            raise ValidationError('Pending public-key input must not have edge whitespace.')

    @staticmethod
    def _partial_public_key_allowed_chars(encoding: bytes) -> set[str]:
        """Return allowed characters for a partial manual public key."""
        if encoding == PublicKeyEncoding.BASE32:
            return set('abcdefghijklmnopqrstuvwxyz234567') | {' '}

        if encoding == PublicKeyEncoding.BASE58:
            return set(B58Alphabet.B58_ALPHABET) | {' '}

        raise ValidationError('Invalid pending public-key input encoding.')

    @staticmethod
    def _partial_public_key_max_length(encoding: bytes) -> int:
        """Return maximum stored partial-key length for an encoding."""
        if encoding == PublicKeyEncoding.BASE32:
            return CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY

        if encoding == PublicKeyEncoding.BASE58:
            return CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY

        raise ValidationError('Invalid pending public-key input encoding.')

    @staticmethod
    def _validate_no_local_state(x448_private_key          : bytes,
                                 ml_kem_private_key        : bytes,
                                 local_ml_kem_key_material : bytes,
                                 ml_kem_shared_secret      : bytes,
                                 ) -> None:
        """Reject private hybrid fields on records that do not retain local state."""
        PendingKey.validate_empty_bytes('X448 private key',          x448_private_key)
        PendingKey.validate_empty_bytes('ML-KEM private key',        ml_kem_private_key)
        PendingKey.validate_empty_bytes('local ML-KEM key material', local_ml_kem_key_material)
        PendingKey.validate_empty_bytes('ML-KEM shared secret',      ml_kem_shared_secret)

    @staticmethod
    def _validate_local_state(x448_private_key          : bytes,
                              ml_kem_private_key        : bytes,
                              local_ml_kem_key_material : bytes,
                              ml_kem_shared_secret      : bytes,
                              ) -> None:
        """Validate all private material retained for an unfinished hybrid exchange."""
        X448PrivKey    .from_private_bytes(x448_private_key)
        MLKEMPrivateKey.from_private_bytes(ml_kem_private_key)

        validate_ml_kem_key_material(local_ml_kem_key_material)
        if ml_kem_shared_secret:
            MLKEMSharedKey(ml_kem_shared_secret)
        else:
            PendingKey.validate_empty_bytes('ML-KEM shared secret', ml_kem_shared_secret)

    @staticmethod
    def validate_empty_bytes(label: str, value: bytes) -> None:
        """Require an unused key-material field to contain an empty byte string."""
        validate_bytes(value, label=label, empty_allowed=True)
        if value:
            raise ValidationError(f'Pending key {label} must be empty for this record state.')
