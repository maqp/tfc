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

from hmac import compare_digest
from typing import cast, Generic, Optional as O, Self, TypeVar

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt

from src.common.crypto.algorithms.aead import auth_and_decrypt, encrypt_and_sign
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.algorithms.csprng import csprng
from src.common.crypto.pt_ct import (
    Ciphertext,
    CommandHeaderCT,
    CommandHeaderPT,
    FileInnerCT,
    FileInnerPT,
    LocalKeySetCT,
    LocalKeySetPT,
    MessageHeaderContactCT,
    MessageHeaderContactPT,
    MessageHeaderUserCT,
    MessageHeaderUserPT,
    MsgInnerCT,
    MsgInnerPT,
    MulticastFileCT,
    MulticastFilePT,
    Plaintext,
    PSKCT,
    PSKPT,
)
from src.common.exceptions import CriticalError
from src.common.statics import CryptoVarLength, FieldLength, KeyLength
from src.common.utils.validators import validate_bytes


class SymmetricKey:
    """SymmetricKey object is a wrapper for symmetric keys.

    This object is used for type safety, and to encapsulate
    the key during use to prevent accidental exfiltration.
    """

    def __init__(self,
                 key_bytes      : O[bytes] = None,
                 *,
                 allow_zero_key : bool     = False
                 ) -> None:
        """Create a new SymmetricKey object."""
        if key_bytes is None:
            key_bytes = csprng(KeyLength.SYMMETRIC_KEY)

        self.validate_key_bytes(key_bytes, allow_zero_key)

        self.__key_bytes = key_bytes

    @staticmethod
    def validate_key_bytes(key_bytes      : O[bytes],
                           allow_zero_key : bool = False
                           ) -> None:
        """Validate key bytes."""
        if key_bytes is None:
            raise CriticalError('Key bytes not set.')

        validate_bytes(key_bytes,
                       label         = 'key_bytes',
                       is_length     = KeyLength.SYMMETRIC_KEY,
                       not_all_zeros = not allow_zero_key)

    @property
    def is_zero_key(self) -> bool:
        """Return True if the key is a zero key, otherwise False."""
        return all(byte == 0 for byte in self.raw_bytes)

    def encrypt_and_sign(self,
                         plaintext : bytes,
                         ad        : bytes = b'',
                         ) -> bytes:
        """Encrypt plaintext using the symmetric key."""
        self.validate_key_bytes(self.__key_bytes)
        return encrypt_and_sign(plaintext=plaintext, key=self.__key_bytes, ad=ad)

    def auth_and_decrypt(self,
                         nonce_ct_tag : bytes,
                         database     : str   = '',
                         ad           : bytes = b'',
                         ) -> bytes:
        """Authenticate and decrypt ciphertext using the symmetric key."""
        self.validate_key_bytes(self.__key_bytes)
        return auth_and_decrypt(nonce_ct_tag=nonce_ct_tag, key=self.__key_bytes, database=database, ad=ad)

    @property
    def raw_bytes(self) -> bytes:
        """Export the symmetric key."""
        key_bytes = cast(O[bytes], self.__key_bytes)
        if key_bytes is None:
            raise CriticalError('Key bytes not set.')

        return key_bytes


# ┌──────────────────────┐
# │ Generic Type Wrapper │
# └──────────────────────┘

PT = TypeVar('PT', bound=Plaintext)
CT = TypeVar('CT', bound=Ciphertext)

class TypedSymmetricKey(Generic[PT, CT]):
    """\
    Generic wrapper for Symmetric Keys with specific
    Plaintext/Ciphertext parameters and return types.

    TypedSymmetricKey allows mypy linter to track correct type Plaintext
    and Ciphertext objects are handled by the correct symmetric key type.
    """

    PLAINTEXT_TYPE  : type[PT]
    CIPHERTEXT_TYPE : type[CT]

    def __init__(self,
                 key_bytes      : O[bytes] = None,
                 *,
                 allow_zero_key : bool     = False
                 ) -> None:
        """Create a new TypedSymmetricKey object."""
        if key_bytes is None:
            key_bytes = csprng(KeyLength.SYMMETRIC_KEY)

        self.validate_key_bytes(key_bytes, allow_zero_key)

        self.__key_bytes = key_bytes

    @property
    def is_zero_key(self) -> bool:
        """Return True if the key is a zero key, otherwise False."""
        return all(byte == 0 for byte in self.raw_bytes)

    @staticmethod
    def validate_key_bytes(key_bytes      : O[bytes],
                           allow_zero_key : bool = False
                           ) -> None:
        """Validate key bytes."""
        if key_bytes is None:
            raise CriticalError('Key bytes not set.')

        validate_bytes(key_bytes,
                       label         = 'key_bytes',
                       is_length     = KeyLength.SYMMETRIC_KEY,
                       not_all_zeros = not allow_zero_key)

    def encrypt_and_sign(self, plaintext: PT) -> CT:
        """Encrypt plaintext using the symmetric key."""
        self.validate_key_bytes(self.__key_bytes)

        ciphertext = encrypt_and_sign(plaintext = plaintext.pt_bytes,
                                      key       = self.__key_bytes)

        return self.CIPHERTEXT_TYPE(ciphertext)

    def auth_and_decrypt(self, nonce_ct_tag: CT, database: str = '') -> PT:
        """Authenticate and decrypt ciphertext using the symmetric key."""
        self.validate_key_bytes(self.__key_bytes)

        plaintext = auth_and_decrypt(nonce_ct_tag = nonce_ct_tag.ct_bytes,
                                     key          = self.__key_bytes,
                                     database     = database)

        return self.PLAINTEXT_TYPE(plaintext)

    @property
    def raw_bytes(self) -> bytes:
        """Export the symmetric key bytes."""
        key_bytes = cast(O[bytes], self.__key_bytes)
        if key_bytes is None:
            raise CriticalError('Key bytes not set.')

        return key_bytes


# ┌─────────────┐
# │ Header Keys │
# └─────────────┘

class HeaderKey(TypedSymmetricKey[PT, CT], Generic[PT, CT]):
    """Generic base for header-keys."""
    pass

class HeaderKeyLocal(HeaderKey[CommandHeaderPT, CommandHeaderCT]):
    """SymmetricKey object for command headers."""
    PLAINTEXT_TYPE  = CommandHeaderPT
    CIPHERTEXT_TYPE = CommandHeaderCT

class HeaderKeyUser(HeaderKey[MessageHeaderUserPT, MessageHeaderUserCT]):
    """The static symmetric key that encrypts/decrypts hash ratchet counter sent to contact."""
    PLAINTEXT_TYPE  = MessageHeaderUserPT
    CIPHERTEXT_TYPE = MessageHeaderUserCT

class HeaderKeyContact(HeaderKey[MessageHeaderContactPT, MessageHeaderContactCT]):
    """The static symmetric key that decrypts hash ratchet counter of message from contact."""
    PLAINTEXT_TYPE  = MessageHeaderContactPT
    CIPHERTEXT_TYPE = MessageHeaderContactCT

    @classmethod
    def generate_zero_key(cls) -> Self:
        """Generate zero key.

        This key is used as a placeholder for contact's
        PSK, until the key-file has been exchanged.
        """
        zero_key_bytes = bytes(KeyLength.SYMMETRIC_KEY)
        return cls(zero_key_bytes, allow_zero_key=True)


# ┌──────────────────┐
# │ Long Packet Keys │
# └──────────────────┘

class LongFileKey(TypedSymmetricKey[FileInnerPT, FileInnerCT]):
    """Inner layer encryption key for long files.

    This key is used to provide an inner layer of encryption, which provides sender based control.
    If the user aborts sending the file before the last 1-2 datagrams (that contain LongFileKey) are
    sent, the recipient is not able to decrypt the received file.
    """
    PLAINTEXT_TYPE  = FileInnerPT
    CIPHERTEXT_TYPE = FileInnerCT

class LongMessageKey(TypedSymmetricKey[MsgInnerPT, MsgInnerCT]):
    """Inner layer encryption key for long files.

    Same as LongFileKey, but for messages long enough to require multiple datagrams.
    """
    PLAINTEXT_TYPE  = MsgInnerPT
    CIPHERTEXT_TYPE = MsgInnerCT


# ┌──────────────┐
# │ Message Keys │
# └──────────────┘

# Note: These keys are only used to move Ratchet Keys around, as real
# RatchetKey objects require the internal state setup during the init.

class MessageKeyLocal(SymmetricKey):
    """Forward Secret MessageKey that Transmitter Program uses encrypt commands to Receiver Program."""

class MessageKey(SymmetricKey):
    """MessageKey is a RatchetKey instance used during generation and transport."""

    def psk_identifier(self) -> bytes:
        """Identify the initial PSK message key without exposing it."""
        return blake2b(self.raw_bytes, person=b'tfc-psk-id-v1')

class MessageKeyUser(MessageKey):
    """Forward Secret MessageKey that the user uses to encrypt messages/files to contact."""
    pass

class MessageKeyContact(MessageKey):
    """Forward Secret MessageKey that the contact uses to encrypt messages/files to user."""

    @classmethod
    def generate_zero_key(cls) -> Self:
        """Generate the placeholder receive key used during a pending PSK exchange."""
        zero_key_bytes = bytes(KeyLength.SYMMETRIC_KEY)
        return cls(zero_key_bytes, allow_zero_key=True)


# ┌───────────┐
# │ File Keys │
# └───────────┘

class MulticastFileKey(TypedSymmetricKey[MulticastFilePT, MulticastFileCT]):
    """MulticastFileKey is a symmetric key used to encrypt multicasted files sent to all window members."""
    PLAINTEXT_TYPE  = MulticastFilePT
    CIPHERTEXT_TYPE = MulticastFileCT


# ┌─────────────────────┐
# │ Key Encryption Keys │
# └─────────────────────┘

# Used for sending encrypted keys.

class LocalKeyProtectionKey(TypedSymmetricKey[LocalKeySetPT, LocalKeySetCT]):
    """Protect the local keyset during delivery to Receiver Program."""
    PLAINTEXT_TYPE  = LocalKeySetPT
    CIPHERTEXT_TYPE = LocalKeySetCT

    def to_base10(self) -> str:
        """Append a four-byte BLAKE2b checksum and encode as 87 decimal digits."""
        checksum = blake2b(self.raw_bytes, digest_size=FieldLength.LKPK_CHECKSUM)
        encoded  = str(int.from_bytes(self.raw_bytes + checksum))
        return encoded.zfill(CryptoVarLength.ENCODED_B10_LKPK)

    @classmethod
    def from_base10(cls, encoded_key: str) -> Self:
        """Decode a fixed-width decimal LKPK and verify its checksum before use."""
        if len(encoded_key) != CryptoVarLength.ENCODED_B10_LKPK or not encoded_key.isascii() or not encoded_key.isdecimal():
            raise ValueError('Enter all 87 decimal digits.')

        try:
            decoded = int(encoded_key).to_bytes(KeyLength.SYMMETRIC_KEY + FieldLength.LKPK_CHECKSUM)
        except OverflowError as error:
            raise ValueError('Invalid local key protection key.') from error

        key_bytes = decoded[:-FieldLength.LKPK_CHECKSUM]
        checksum  = decoded[-FieldLength.LKPK_CHECKSUM:]
        if not compare_digest(checksum, blake2b(key_bytes, digest_size=FieldLength.LKPK_CHECKSUM)):
            raise ValueError('Invalid local key protection key checksum.')

        return cls(key_bytes)


class PSKEncryptionKey(TypedSymmetricKey[PSKPT, PSKCT]):
    """Protect one PSK root key with a password-derived key and a fixed nonce.

    Each export derives a fresh protection key using a random salt and encrypts
    exactly one message with that key. A fixed nonce has the added benefit we
    don't need to serialize it for transport. The uniqueness of ciphertexts is
    guaranteed by the PSK password and salt.
    """
    PLAINTEXT_TYPE  = PSKPT
    CIPHERTEXT_TYPE = PSKCT
    _NONCE          = b'\x01' + bytes(KeyLength.XCHACHA20_NONCE - 1)

    def encrypt_and_sign(self, plaintext: PSKPT) -> PSKCT:
        """Encrypt one PSK root key and return the ciphertext and tag."""
        self.validate_key_bytes(self.raw_bytes)
        validate_bytes(plaintext.pt_bytes, is_length=KeyLength.SYMMETRIC_KEY)

        ct_tag = crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext.pt_bytes, b'', self._NONCE, self.raw_bytes)
        return PSKCT(ct_tag)

    def auth_and_decrypt(self, nonce_ct_tag: PSKCT, database: str = '') -> PSKPT:
        """Restore the fixed nonce and authenticate the encrypted PSK root key."""
        return super().auth_and_decrypt(PSKCT(self._NONCE + nonce_ct_tag.ct_bytes), database)

class MasterKeyRekeying(SymmetricKey):
    """Master key delivered to sender process during rekeying."""
    pass


# ┌────────────────────┐
# │ Public Key Related │
# └────────────────────┘

class X448SharedKey(SymmetricKey):
    """X448 Shared Key object.

    Note: The SharedSecret passed to this object MUST first be passed through the BLAKE2b KDF.
    """
    def __init__(self, key_bytes: bytes) -> None:
        """Create a new X448SharedKey object."""
        super().__init__(key_bytes)


class MLKEMSharedKey(SymmetricKey):
    """ML-KEM Shared Key object."""

    def __init__(self, key_bytes: bytes) -> None:
        """Create a new MLKEMSharedKey object."""
        super().__init__(key_bytes)


# ┌───────────────┐
# │ Relay Program │
# └───────────────┘

class BufferKey(SymmetricKey):
    """\
    BufferKey is a symmetric key used to encrypt Relay Program's
    data that's cached on disk, or persistently stored on disk.
    """
    pass
