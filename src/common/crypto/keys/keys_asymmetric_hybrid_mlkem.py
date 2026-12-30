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

from typing import Callable, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey

from src.common.statics import CryptoVarLength
from src.common.utils.validators import validate_bytes

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import MLKEMSharedKey


class MLKEMCiphertextBytes:
    """Typed wrapper for the ML-KEM ciphertext bytes."""

    def __init__(self, ct_bytes: bytes) -> None:
        """Create new MLKEMCiphertextBytes object."""
        validate_bytes(ct_bytes,
                       label         = 'ML-KEM ciphertext',
                       is_length     = CryptoVarLength.ML_KEM_CIPHERTEXT,
                       not_all_zeros = True)
        self.__ct_bytes = ct_bytes

    @property
    def raw_bytes(self) -> bytes:
        """Return the MLKEM ciphertext bytes."""
        return self.__ct_bytes


class MLKEMPublicKey:
    """MLKEMPublicKey is a wrapper for the post-quantum ML-KEM-1024 public key."""

    def __init__(self, public_key: MLKEM1024PublicKey) -> None:
        """Create new MLKEMPublicKey object."""
        self.validate_public_key(public_key)
        self.__public_key = public_key

    def __reduce__(self) -> tuple[Callable[[bytes], 'MLKEMPublicKey'], tuple[bytes]]:
        """Serialize by raw public bytes to support multiprocessing queues."""
        return type(self).from_public_bytes, (self.public_bytes,)

    @staticmethod
    def validate_public_key(public_key: MLKEM1024PublicKey) -> None:
        """Validate the public key object."""
        public_bytes = public_key.public_bytes_raw()
        validate_bytes(public_bytes,
                       label         = 'ML-KEM public key bytes',
                       is_length     = CryptoVarLength.ML_KEM_PUBLIC_KEY,
                       not_all_zeros = True)

    @property
    def public_bytes(self) -> bytes:
        """Return the public key's bytes."""
        self.validate_public_key(self.__public_key)
        return self.__public_key.public_bytes_raw()

    @classmethod
    def from_public_bytes(cls, public_bytes: bytes) -> 'MLKEMPublicKey':
        """Create new MLKEMPublicKey object from public bytes."""
        validate_bytes(public_bytes,
                       label         = 'public bytes',
                       is_length     = CryptoVarLength.ML_KEM_PUBLIC_KEY,
                       not_all_zeros = True)

        public_key = MLKEM1024PublicKey.from_public_bytes(public_bytes)

        return cls(public_key)

    def encapsulate(self) -> tuple['MLKEMSharedKey', MLKEMCiphertextBytes]:
        """Encapsulate a shared key for this ML-KEM public key."""
        from src.common.crypto.algorithms.ml_kem import MLKEM1024

        return MLKEM1024.encapsulate(self.__public_key)


class MLKEMPrivateKey:
    """MLKEMPrivateKey is a wrapper for the post-quantum ML-KEM-1024 private key."""

    def __init__(self, private_key: MLKEM1024PrivateKey) -> None:
        """Create new MLKEMPrivateKey object."""
        self.validate_private_key(private_key)
        self.__private_key = private_key

    @classmethod
    def generate(cls) -> 'MLKEMPrivateKey':
        """Generate new MLKEMPrivateKey object."""
        from src.common.crypto.algorithms.ml_kem import MLKEM1024

        return MLKEMPrivateKey(MLKEM1024.generate_private_key())

    @classmethod
    def from_private_bytes(cls, private_bytes: bytes) -> 'MLKEMPrivateKey':
        """Create new MLKEMPrivateKey object from raw private seed bytes."""
        validate_bytes(private_bytes,
                       label         = 'ML-KEM private key bytes',
                       is_length     = CryptoVarLength.ML_KEM_PRIVATE_KEY,
                       not_all_zeros = True)
        return MLKEMPrivateKey(MLKEM1024PrivateKey.from_seed_bytes(private_bytes))

    @staticmethod
    def validate_private_key(private_key: MLKEM1024PrivateKey) -> None:
        """Validate the private key object."""
        private_bytes = private_key.private_bytes_raw()
        validate_bytes(private_bytes,
                       label         = 'ML-KEM private key bytes',
                       is_length     = CryptoVarLength.ML_KEM_PRIVATE_KEY,
                       not_all_zeros = True)

    @property
    def public_key(self) -> MLKEMPublicKey:
        """Return the public key object."""
        return MLKEMPublicKey(self.__private_key.public_key())

    @property
    def private_bytes(self) -> bytes:
        """Return the private key's bytes."""
        self.validate_private_key(self.__private_key)
        return self.__private_key.private_bytes_raw()

    def decapsulate(self, ciphertext: MLKEMCiphertextBytes) -> 'MLKEMSharedKey':
        """Decapsulate a shared key from an ML-KEM ciphertext."""
        from src.common.crypto.algorithms.ml_kem import MLKEM1024

        return MLKEM1024.decapsulate(self.__private_key, ciphertext)
