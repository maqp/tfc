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
from typing import Self

from cryptography.hazmat.primitives.asymmetric.x448 import X448PublicKey

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PubKey
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, HeaderKeyUser, MessageKeyContact, MessageKeyUser, MLKEMSharedKey, X448SharedKey
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CryptoVarLength, DomainSeparator, FieldLength, KeyLength, MLKEMKeyMaterialType
from src.common.utils.validators import validate_bytes, validate_ml_kem_key_material


@dataclass(frozen=True, slots=True)
class HybridPublicKey:
    """Store an ML-KEM type and value alongside an X448 public key.

    Use the same serialization for manual key entry, datagrams, and key
    derivation: [ML-KEM type][X448 public key][ML-KEM value]. TFC defines
    this field order. Serializing the keys does not cryptographically bind them.

    The individual key formats are specified in RFC 7748 section 5 and FIPS 203:
    https://www.rfc-editor.org/rfc/rfc7748.html#section-5
    https://csrc.nist.gov/pubs/fips/203/final
    """

    ml_kem_type     : MLKEMKeyMaterialType
    ml_kem_value    : bytes
    x448_public_key : X448PubKey

    def __post_init__(self) -> None:
        """Check the ML-KEM value before using it in a key exchange."""
        validate_ml_kem_key_material(self.ml_kem_type.value + self.ml_kem_value)

    def serialize(self) -> bytes:
        """Join the type byte, X448 key, and ML-KEM value for transmission or derivation."""
        return self.ml_kem_type.value + self.x448_public_key.x448_public_key.public_bytes_raw() + self.ml_kem_value

    @classmethod
    def from_bytes(cls, public_key_bytes: bytes) -> Self:
        """Read the type byte and both key fields from a serialized hybrid key."""
        if len(public_key_bytes) != CryptoVarLength.HYBRID_PUBLIC_KEY:
            raise RuntimeError('Invalid public key length.')

        try:
            ml_kem_type = MLKEMKeyMaterialType(public_key_bytes[:1])
        except ValueError as error:
            raise ValidationError('Invalid ML-KEM key material type.') from error

        x448_end = 1 + CryptoVarLength.X448_PUBLIC_KEY
        x448_key = X448PubKey(X448PublicKey.from_public_bytes(public_key_bytes[1:x448_end]))
        return cls(ml_kem_type     = ml_kem_type,
                   ml_kem_value    = public_key_bytes[x448_end:],
                   x448_public_key = x448_key)


@dataclass(frozen=True, slots=True)
class HybridSubkeys:
    """Directional keys and fingerprints derived by the hybrid KDF."""
    tx_header_key  : HeaderKeyUser
    rx_header_key  : HeaderKeyContact
    tx_message_key : MessageKeyUser
    rx_message_key : MessageKeyContact
    tx_fingerprint : FingerprintUser
    rx_fingerprint : FingerprintContact


def user_uses_ml_kem_public_key(user_onion_pub_key    : bytes,
                                contact_onion_pub_key : bytes,
                                ) -> bool:
    """Select complementary ML-KEM roles from the two Onion public keys.

    This function uses a very basic algorithm to randomize which user goes first.
    It sorts the keys to ensure both users have same input, hashes the concatenated
    keys in order, and then reduces the unpredictable 1 bytes digest to single boolean
    that decides whether the smaller key goes first.

    This is still trivially gamifiable by the person who creates a profile for
    the contact after they receive the contact's TFC address. The goal is not to
    force a fair coin toss, but to just randomize who goes first. This is to
    even out users' effort, to ensure a user with small Onion Service address
    won't always have to type the key first.

    Unlike with ML-KEM-512 and ML-KEM-768, with ML-KEM-1024 the public key and
    ciphertext have identical sizes, so it doesn't matter which user goes first.

    In fact, not gamifying the system is beneficial for the user because that way
    they won't overburden their contact with the first batch of work. This way the
    contact can focus on adding someone else while the user starts the key exchange
    typing.
    """
    validate_bytes(user_onion_pub_key,
                   label         = 'user Onion public key',
                   is_length     = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                   not_all_zeros = True)

    validate_bytes(contact_onion_pub_key,
                   label         = 'contact Onion public key',
                   is_length     = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                   not_all_zeros = True)

    # Hash the same ordered identity pair at both endpoints so they select opposite roles.
    smaller_key, larger_key = sorted((user_onion_pub_key, contact_onion_pub_key))
    role_digest = blake2b(smaller_key + larger_key,
                          person      = DomainSeparator.HYBRID_KEX_ROLE,
                          digest_size = FieldLength.ENCODED_BOOLEAN)
    smaller_key_uses_public_key = int.from_bytes(role_digest) % 2 == 0

    return (user_onion_pub_key == smaller_key) == smaller_key_uses_public_key


def derive_hybrid_subkeys(shared_key_x448          : X448SharedKey,
                          shared_key_ml_kem        : MLKEMSharedKey,
                          user_public_key_bytes    : bytes,
                          contact_public_key_bytes : bytes,
                          ) -> HybridSubkeys:
    """Derive directional MLKEM1024-X448 keys and authentication fingerprints.

    This function derives TFC's unidirectional message keys by binding the
    shared secrets X448 public keys, and the MLKEM public key and ciphertext.

    Binding the shared secrets to the public key/CT is borrowed from X-Wing[0],
    and it provides MAL-BIND-K-PK and MAL-BIND-K-CT security:
      An Attacker who crafts different public keys or ciphertexts that produce
    identical X448 or ML-KEM shared secrets, will still lead to user and their
    contact deriving different hybrid_shared_keys and thus fingerprints,
    because feed in attacker's public key / CT bytes.

    TFC uses unique combinations of the public key bytes and the domain separators
    to derive unique subkeys for header keys, message keys, and fingerprints.

    Using domain separated keys as fingerprints ensures attackers can not map
    fingerprints eavesdropped from the authenticated out-of-band channel to the
    public keys that CNE-attacker can observe on Relay Program.

    [0] https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
    """
    # Order the values typed into Transmitter to ensure both users derive same values.
    # The prefix of public key is \x00 and prefix of ciphertext is \x01 so public key is the first one.
    public_key_message, ciphertext_message = sorted((user_public_key_bytes, contact_public_key_bytes))

    hybrid_shared_key = blake2b(public_key_message + ciphertext_message,
                                key         = shared_key_ml_kem.raw_bytes + shared_key_x448.raw_bytes,
                                person      = DomainSeparator.HYBRID_MLKEM1024_X448,
                                digest_size = KeyLength.SYMMETRIC_KEY)

    # Derive separate header and message keys for sending and receiving.
    tx_header_key  = blake2b(contact_public_key_bytes, hybrid_shared_key, person=DomainSeparator.HEADER_KEY,  digest_size=KeyLength.SYMMETRIC_KEY)
    rx_header_key  = blake2b(user_public_key_bytes,    hybrid_shared_key, person=DomainSeparator.HEADER_KEY,  digest_size=KeyLength.SYMMETRIC_KEY)
    tx_message_key = blake2b(contact_public_key_bytes, hybrid_shared_key, person=DomainSeparator.MESSAGE_KEY, digest_size=KeyLength.SYMMETRIC_KEY)
    rx_message_key = blake2b(user_public_key_bytes,    hybrid_shared_key, person=DomainSeparator.MESSAGE_KEY, digest_size=KeyLength.SYMMETRIC_KEY)

    # Use the same public keys to derive the fingerprints users compare.
    tx_fingerprint = blake2b(contact_public_key_bytes, hybrid_shared_key, person=DomainSeparator.FINGERPRINT, digest_size=CryptoVarLength.FINGERPRINT)
    rx_fingerprint = blake2b(user_public_key_bytes,    hybrid_shared_key, person=DomainSeparator.FINGERPRINT, digest_size=CryptoVarLength.FINGERPRINT)

    derived_values = (tx_message_key, rx_message_key,
                      tx_header_key,  rx_header_key,
                      tx_fingerprint, rx_fingerprint)

    if len(set(derived_values)) != len(derived_values):
        raise CriticalError('Derived subkeys were not unique.')

    return HybridSubkeys(tx_header_key  = HeaderKeyUser     (tx_header_key),
                         rx_header_key  = HeaderKeyContact  (rx_header_key),
                         tx_message_key = MessageKeyUser    (tx_message_key),
                         rx_message_key = MessageKeyContact (rx_message_key),
                         tx_fingerprint = FingerprintUser   (tx_fingerprint),
                         rx_fingerprint = FingerprintContact(rx_fingerprint))
