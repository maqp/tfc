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

import unittest

from src.backend.transmitter.key_exchanges.hybrid_key_state import PendingHybridKeyStore, PendingMLKEM1024X448Exchange
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMCiphertextBytes, MLKEMPrivateKey
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser, MLKEMSharedKey
from src.common.entities.nick import Nick
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, KexStatus, KeyLength, MLKEMKeyMaterialType
from tests.factories import create_contact


class TestPendingHybridKeyState(unittest.TestCase):
    """Test validated local KEM state and mutable exchange results."""

    def setUp(self) -> None:
        """Create real typed X448 and ML-KEM key pairs."""
        self.x448_private  = X448PrivKey.from_private_bytes(b'X' * 56)
        self.x448_public   = self.x448_private.x448_pub_key
        self.mlkem_private = MLKEMPrivateKey.generate()
        self.mlkem_public  = self.mlkem_private.public_key

    # ┌──────────────────────────┐
    # │ Pending Hybrid Key Store │
    # └──────────────────────────┘

    def test_store_defaults_to_tagged_public_key_and_exposes_exact_objects(self) -> None:
        """Derive tagged public material and preserve every typed key object."""
        store = PendingHybridKeyStore(self.x448_private, self.x448_public,
                                      self.mlkem_private, self.mlkem_public)
        self.assertIs(store.x448_private_key_user, self.x448_private)
        self.assertIs(store.x448_public_key_user, self.x448_public)
        self.assertIs(store.ml_kem_private_key_user, self.mlkem_private)
        self.assertEqual(store.ml_kem_key_material_user,
                         bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + self.mlkem_public.public_bytes)
        self.assertIsNone(store.ml_kem_shared_secret)
        self.assertTrue(store.use_user_pubkey_and_contact_ct)

    def test_explicit_valid_material_and_role_are_retained(self) -> None:
        """Retain a restored role, tagged material, and shared secret."""
        material = bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + self.mlkem_public.public_bytes
        secret   = MLKEMSharedKey(b'S' * KeyLength.SYMMETRIC_KEY)
        store    = PendingHybridKeyStore(self.x448_private, self.x448_public,
                                         self.mlkem_private, self.mlkem_public, False, material, secret)
        self.assertEqual(store.ml_kem_key_material_user, material)
        self.assertIs(store.ml_kem_shared_secret, secret)
        self.assertFalse(store.use_user_pubkey_and_contact_ct)

    def test_invalid_explicit_material_is_rejected(self) -> None:
        """Reject malformed, untyped, and all-zero restored KEM material."""
        invalid_materials = [
            b'invalid',
            b'\xff' + self.mlkem_public.public_bytes,
            bytes(MLKEMKeyMaterialType.PUBLIC_KEY) + bytes(CryptoVarLength.ML_KEM_PUBLIC_KEY),
        ]
        for material in invalid_materials:
            with self.subTest(material=material[:1]), self.assertRaises(ValidationError):
                PendingHybridKeyStore(self.x448_private, self.x448_public,
                                      self.mlkem_private, self.mlkem_public,
                                      ml_kem_key_material_user=material)

    def test_response_and_decapsulation_updates_preserve_typed_material(self) -> None:
        """Store each protocol role's shared secret and responder ciphertext."""
        store = PendingHybridKeyStore(self.x448_private, self.x448_public,
                                      self.mlkem_private, self.mlkem_public)
        first      = MLKEMSharedKey(b'A' * KeyLength.SYMMETRIC_KEY)
        second     = MLKEMSharedKey(b'B' * KeyLength.SYMMETRIC_KEY)
        ciphertext = MLKEMCiphertextBytes(b'C' * CryptoVarLength.ML_KEM_CIPHERTEXT)
        store.set_response_ciphertext(first, ciphertext)
        self.assertIs(store.ml_kem_shared_secret, first)
        self.assertEqual(store.ml_kem_key_material_user,
                         bytes(MLKEMKeyMaterialType.CIPHERTEXT) + ciphertext.raw_bytes)
        store.set_decapsulated_shared_secret(second)
        self.assertIs(store.ml_kem_shared_secret, second)

    # ┌─────────────────────────┐
    # │ Pending Hybrid Exchange │
    # └─────────────────────────┘

    def test_pending_exchange_defaults_bind_real_contact_and_keys(self) -> None:
        """Bind a new contact and initialize every result as pending."""
        contact = create_contact()
        exchange = PendingMLKEM1024X448Exchange(contact.onion_pub_key, Nick('Alice'), contact,
                                                self.x448_private, self.x448_public)
        self.assertIs(exchange.pub_key_contact, contact.onion_pub_key)
        self.assertEqual(exchange.nick, Nick('Alice'))
        self.assertIs(exchange.contact, contact)
        self.assertIs(exchange.x448_private_key_user, self.x448_private)
        self.assertIs(exchange.x448_public_key_user, self.x448_public)
        self.assertTrue(exchange.is_new_key_exchange)
        self.assertIsNone(exchange.hybrid_key_store)
        self.assertIsNone(exchange.tx_fp)
        self.assertIsNone(exchange.rx_fp)
        self.assertIsNone(exchange.tx_hk)
        self.assertIsNone(exchange.tx_mk)
        self.assertIsNone(exchange.rx_hk)
        self.assertIsNone(exchange.rx_mk)
        self.assertIs(exchange.kex_status, KexStatus.PUB_KEY_PENDING)

    def test_pending_exchange_retains_mutable_rotation_results(self) -> None:
        """Retain typed results while an existing contact's exchange progresses."""
        contact = create_contact(kex_status=KexStatus.PUB_KEY_PENDING)
        store   = PendingHybridKeyStore(self.x448_private, self.x448_public,
                                        self.mlkem_private, self.mlkem_public)
        exchange = PendingMLKEM1024X448Exchange(contact.onion_pub_key, Nick('Alice'), contact,
                                                self.x448_private, self.x448_public,
                                                is_new_key_exchange=False, hybrid_key_store=store)
        tx_fp = FingerprintUser(b'T' * CryptoVarLength.FINGERPRINT)
        rx_fp = FingerprintContact(b'R' * CryptoVarLength.FINGERPRINT)
        tx_hk = HeaderKeyUser(    b'A' * KeyLength.SYMMETRIC_KEY)
        tx_mk = MessageKeyUser(   b'B' * KeyLength.SYMMETRIC_KEY)
        rx_hk = HeaderKeyContact( b'C' * KeyLength.SYMMETRIC_KEY)
        rx_mk = MessageKeyContact(b'D' * KeyLength.SYMMETRIC_KEY)

        exchange.tx_fp      = tx_fp
        exchange.rx_fp      = rx_fp
        exchange.tx_hk      = tx_hk
        exchange.tx_mk      = tx_mk
        exchange.rx_hk      = rx_hk
        exchange.rx_mk      = rx_mk
        exchange.kex_status = KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING

        self.assertFalse(exchange.is_new_key_exchange)
        self.assertIs(exchange.hybrid_key_store, store)
        self.assertIs(exchange.tx_fp, tx_fp)
        self.assertIs(exchange.rx_fp, rx_fp)
        self.assertIs(exchange.tx_hk, tx_hk)
        self.assertIs(exchange.tx_mk, tx_mk)
        self.assertIs(exchange.rx_hk, rx_hk)
        self.assertIs(exchange.rx_mk, rx_mk)
        self.assertIs(exchange.kex_status, KexStatus.PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING)


if __name__ == '__main__':
    unittest.main()
