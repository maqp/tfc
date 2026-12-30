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

import nacl
import nacl.bindings
import nacl.exceptions

from src.common.crypto.algorithms.csprng import csprng
from src.common.exceptions import CriticalError
from src.common.statics import CompoundFieldLength, CryptoVarLength, KeyLength
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes


def encrypt_and_sign(plaintext : bytes,       # Plaintext to encrypt
                     key       : bytes,       # 32-byte symmetric key
                     ad        : bytes = b''  # Associated data
                     ) -> bytes:              # Nonce + ciphertext + tag
    """Encrypt plaintext with XChaCha20-Poly1305 (IETF variant).

    ChaCha20 is a stream cipher published by Daniel J. Bernstein (djb)
    in 2008. The algorithm is an improved version of Salsa20 -- another
    stream cipher by djb -- selected by ECRYPT into the eSTREAM
    portfolio in 2008. The improvement in question is, ChaCha20
    increases the per-round diffusion compared to Salsa20 while
    maintaining or increasing speed.

    For more details, see
      https://cr.yp.to/chacha.html
      https://cr.yp.to/snuffle.html
      https://cr.yp.to/snuffle/security.pdf
      https://en.wikipedia.org/wiki/Salsa20#ChaCha_variant

    The Poly1305 is a Wegman-Carter message authentication code (MAC)
    also designed by djb. The MAC is provably secure if ChaCha20 is
    secure[1]. The 128-bit tag space ensures the attacker's advantage to
    create an existential forgery is negligible.

    For more details, see
      https://cr.yp.to/mac.html

    The authentication mode is encrypt-then-MAC which is best practice, as
    it does not violate the cryptographic doom principle[2]. The Libsodium
    documentation states that "[the] decryption will never be performed,
    even partially, before verification".[3]

    The version used in TFC is the XChaCha20-Poly1305-IETF[4], a variant
    of the ChaCha20-Poly1305-IETF (RFC 8439[5]). Quoting libsodium, the
    XChaCha20 (=eXtended-nonce ChaCha20) variant allows encryption of
    ~2^64 bytes per message, encryption of practically unlimited number
    of messages, and safe use of random nonces due to the 192-bit nonce
    space[6].

    The reasons for using XChaCha20-Poly1305 in TFC include

        o Conservative 256-bit key size[7] that matches the 222.8-bit
          security of X448, 256-bit security of ML-KEM-1024, and BLAKE2b
          (with truncated, 256-bit hashes).

        o The Salsa20 algorithm has 21 years of cryptanalysis behind it[8]
          and ChaCha20 has resisted cryptanalysis for 18 years[9][10].
          As of 2026, the best public attacks break
            * 8   / 20 rounds of Salsa20  in 2^245.84 operations[11], and
            * 7.5 / 20 rounds of ChaCha20 in 2^242.02 operations[12].

        o Security against differential and linear cryptanalysis.[13][14]

        o Security against cache-timing attacks on all CPUs (unlike AES
          on CPUs without AES-NI).[15; p.2]

        o The increased diffusion over the well-received Salsa20.[16]

        o The algorithm is much faster compared to AES (in cases where
          the CPU and/or implementation does not support AES-NI).[16]

        o The good name of djb.[17]

    The correctness of the XChaCha20-Poly1305 implementation[18] is
    tested by TFC unit tests. The testing is done in limited scope by
    using the libsodium and official IETF test vectors.

    TFC uses hash-ratchet for messages so massive nonce space is not
    necessary for communication. However, use of random nonces ensures
    that

        o The hash ratchet is resistent against bad backup restores
          that would reuse ratchet keys and possibly counters, and that

        o The databases that are stored on disk countless times with the
          same key, do not requre additional code for nonce counter
          authentication and incrementing.

       [1] https://github.com/jedisct1/libsodium/blob/b81ab0783e084b92af870c464f2f56263632016c/src/libsodium/crypto_aead/xchacha20poly1305/aead_xchacha20poly1305.c#L66
           shows the XChaCha20-Poly1305 IETF variant relies on ChaCha20 over AES for the Poly1305. Thus djb's Poly1305-AES documentation differs from what is actually used.
       [2] https://moxie.org/2011/12/13/the-cryptographic-doom-principle.html
       [3] https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305
       [4] https://tools.ietf.org/html/draft-irtf-cfrg-xchacha-03 (Note: XChaCha was never standardized so the doc is deprecated.)
       [5] https://tools.ietf.org/html/rfc8439
       [6] https://download.libsodium.org/doc/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction
       [7] https://cr.yp.to/snuffle/keysizes.pdf
       [8] https://en.wikipedia.org/wiki/Salsa20#Cryptanalysis_of_Salsa20
       [9] https://eprint.iacr.org/2007/472.pdf
      [10] https://eprint.iacr.org/2015/698.pdf
      [11] https://eprint.iacr.org/2025/289
      [12] https://ieeexplore.ieee.org/document/11569746
      [13] https://www.cryptrec.go.jp/exreport/cryptrec-ex-2601-2016.pdf
      [14] https://eprint.iacr.org/2013/328.pdf
      [15] https://cr.yp.to/antiforgery/cachetiming-20050414.pdf
      [16] https://cr.yp.to/chacha/chacha-20080128.pdf
      [17] https://www.eff.org/sv/deeplinks/2015/04/remembering-case-established-code-speech
      [18] https://github.com/jedisct1/libsodium/blob/master/src/libsodium/crypto_core/hchacha20/core_hchacha20.c
           https://github.com/jedisct1/libsodium/blob/master/src/libsodium/crypto_secretstream/xchacha20poly1305/secretstream_xchacha20poly1305.c
           https://github.com/pyca/pynacl/blob/master/src/nacl/bindings/crypto_aead.py#L349
    """
    validate_bytes(plaintext, label='plaintext', min_length=1,                                          strict=True)
    validate_bytes(key,       label='key',       is_length=KeyLength.SYMMETRIC_KEY, not_all_zeros=True, strict=True)

    nonce = csprng(KeyLength.XCHACHA20_NONCE)

    try:
        ct_tag = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, ad, nonce, key)  # type: bytes
    except nacl.exceptions.CryptoError as e:
        raise CriticalError(str(e))

    validate_bytes(ct_tag, label='ct+tag', is_length=len(plaintext) + CryptoVarLength.POLY1305_TAG, not_all_zeros=True, strict=True)

    return nonce + ct_tag


def auth_and_decrypt(nonce_ct_tag : bytes,       # Nonce + ciphertext + tag
                     key          : bytes,       # 32-byte symmetric key
                     database     : str   = '',  # When provided, gracefully exits TFC when the tag is invalid
                     ad           : bytes = b''  # Associated data
                     ) -> bytes:                 # Plaintext
    """Authenticate and decrypt XChaCha20-Poly1305 ciphertext.

    The Poly1305 tag is checked using constant time `sodium_memcmp`:
      https://download.libsodium.org/doc/helpers#constant-time-test-for-equality

    When TFC decrypts ciphertext from an untrusted source (i.e., a
    contact), no `database` parameter is provided. In such a situation,
    if the tag of the untrusted ciphertext is invalid, TFC discards the
    ciphertext and recovers appropriately.

    When TFC validates the CT and tag, or decrypts ciphertext from a trusted
    source (i.e., a database), the `database` parameter is provided, so the
    function knows which database is in question. In case the validation or the
    authentication fails due to invalid tag, the data is assumed to be either
    tampered with, or corrupted. TFC will in such a case gracefully exit as
    proceeding safely is no longer possible.
    """
    validate_bytes(key, label='key', is_length=KeyLength.SYMMETRIC_KEY, not_all_zeros=True, strict=True)

    nonce, ct_tag = separate_header(nonce_ct_tag, header_length=KeyLength.XCHACHA20_NONCE)

    validate_bytes(nonce,  label='nonce',  is_length  = KeyLength.XCHACHA20_NONCE,      not_all_zeros=True, strict=bool(database))
    validate_bytes(ct_tag, label='ct+tag', min_length = CompoundFieldLength.CT_TAG_MIN, not_all_zeros=True, strict=bool(database))

    try:
        plaintext = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(ct_tag, ad, nonce, key)  # type: bytes
        return plaintext
    except nacl.exceptions.CryptoError:
        if database:
            raise CriticalError(f"Authentication of data in database '{database}' failed.")
        raise
