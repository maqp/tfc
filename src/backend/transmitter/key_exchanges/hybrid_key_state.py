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

from dataclasses import dataclass
from typing import Optional as O

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMCiphertextBytes, MLKEMPrivateKey, MLKEMPublicKey
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey, X448PubKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser, MLKEMSharedKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.statics import KexStatus, MLKEMKeyMaterialType
from src.common.utils.validators import validate_ml_kem_key_material


@dataclass(slots=True)
class PendingMLKEM1024X448Exchange:
    """Mutable state for one unfinished Transmitter hybrid key exchange."""
    pub_key_contact           : OnionPublicKeyContact
    nick                      : Nick
    contact                   : Contact
    x448_private_key_user     : X448PrivKey
    x448_public_key_user      : X448PubKey
    is_new_key_exchange       : bool                       = True
    hybrid_key_store          : O['PendingHybridKeyStore'] = None
    tx_fp                     : O[FingerprintUser]         = None
    rx_fp                     : O[FingerprintContact]      = None
    tx_hk                     : O[HeaderKeyUser]           = None
    tx_mk                     : O[MessageKeyUser]          = None
    rx_hk                     : O[HeaderKeyContact]        = None
    rx_mk                     : O[MessageKeyContact]       = None
    kex_status                : KexStatus                  = KexStatus.PUB_KEY_PENDING
    confirmation_code         : O[ConfirmationCode]        = None
    pending_contact_code      : O[ConfirmationCode]        = None
    pending_contact_confirmed : bool                       = False


class PendingHybridKeyStore:
    """Retain private MLKEM1024-X448 material until contact confirmation."""

    def __init__(self,
                 x448_private_key_user          : X448PrivKey,
                 x448_public_key_user           : X448PubKey,
                 ml_kem_private_key_user        : MLKEMPrivateKey,
                 ml_kem_public_key_user         : MLKEMPublicKey,
                 use_user_pubkey_and_contact_ct : bool              = True,
                 ml_kem_key_material_user       : O[bytes]          = None,
                 ml_kem_shared_secret           : O[MLKEMSharedKey] = None,
                 ) -> None:
        """Store validated local key material and the deterministic KEM role."""
        if ml_kem_key_material_user is None:
            ml_kem_key_material_user = (bytes(MLKEMKeyMaterialType.PUBLIC_KEY)
                                        + bytes(ml_kem_public_key_user.public_bytes))
        validate_ml_kem_key_material(ml_kem_key_material_user)

        self.__x448_private_key_user          : X448PrivKey       = x448_private_key_user
        self.__x448_public_key_user           : X448PubKey        = x448_public_key_user
        self.__ml_kem_private_key_user        : MLKEMPrivateKey   = ml_kem_private_key_user
        self.__ml_kem_key_material_user       : bytes             = bytes(ml_kem_key_material_user)
        self.__ml_kem_shared_secret           : O[MLKEMSharedKey] = ml_kem_shared_secret
        self.__use_user_pubkey_and_contact_ct : bool              = use_user_pubkey_and_contact_ct

    @property
    def x448_private_key_user(self) -> X448PrivKey:
        """Return the pending X448 private key."""
        return self.__x448_private_key_user

    @property
    def x448_public_key_user(self) -> X448PubKey:
        """Return the pending X448 public key."""
        return self.__x448_public_key_user

    @property
    def ml_kem_private_key_user(self) -> MLKEMPrivateKey:
        """Return the pending ML-KEM private key."""
        return self.__ml_kem_private_key_user

    @property
    def ml_kem_key_material_user(self) -> bytes:
        """Return the tagged ML-KEM material sent with the X448 public key."""
        return self.__ml_kem_key_material_user

    @property
    def ml_kem_shared_secret(self) -> O[MLKEMSharedKey]:
        """Return the derived ML-KEM shared secret when contact input supplied it."""
        return self.__ml_kem_shared_secret

    @property
    def use_user_pubkey_and_contact_ct(self) -> bool:
        """Return True when this endpoint sends the ML-KEM public key."""
        return self.__use_user_pubkey_and_contact_ct

    def set_response_ciphertext(self,
                                ml_kem_shared_secret : MLKEMSharedKey,
                                ml_kem_ciphertext    : MLKEMCiphertextBytes,
                                ) -> None:
        """Retain responder ciphertext and its secret for retry-safe delivery."""
        self.__ml_kem_shared_secret     = ml_kem_shared_secret
        self.__ml_kem_key_material_user = (bytes(MLKEMKeyMaterialType.CIPHERTEXT)
                                           + bytes(ml_kem_ciphertext.raw_bytes))

    def set_decapsulated_shared_secret(self, ml_kem_shared_secret: MLKEMSharedKey) -> None:
        """Retain the shared secret recovered from the contact ciphertext."""
        self.__ml_kem_shared_secret = ml_kem_shared_secret
