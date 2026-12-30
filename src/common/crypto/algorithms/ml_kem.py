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

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey

from src.common.crypto.keys.keys_asymmetric_hybrid_mlkem import MLKEMCiphertextBytes
from src.common.crypto.keys.keys_symmetric import MLKEMSharedKey
from src.common.exceptions import CriticalError
from src.common.statics import CryptoVarLength, KeyLength
from src.common.utils.validators import validate_bytes


class MLKEM1024:
    """
    ML-KEM-1024 is the NIST security level 5 (out of 5) post-quantum key encapsulation mechanism,
    standardized in 2024. ML-KEM stands for Module-Lattice-Based Key-Encapsulation Mechanism.

    The algorithm used in the standard is derived from CRYSTALS-Kyber, where
        o CRYSTALS is short for "Cryptographic Suite for Algebraic Lattices".
        o Kyber is not an acronym, but a reference to the Star Wars lightsaber crystals.

    CRYSTALS-Kyber was designed by
        * Roberto Avanzi,      ARM Limited (DE),
        * Joppe Bos,           NXP Semiconductors (BE),
        * Léo Ducas,           CWI Amsterdam (NL) & Leiden University (NL),
        * Eike Kiltz,          Ruhr University Bochum (DE),
        * Tancrède Lepoint,    Amazon Web Services (US),
        * Vadim Lyubashevsky,  IBM Research Zurich (CH),
        * John M. Schanck,     Mozilla (US),
        * Peter Schwabe,       MPI-SP (DE) & Radboud University (NL),
        * Gregor Seiler,       IBM Research Zurich (CH), and
        * Damien Stehle,       CryptoLab Inc (FR).[1]

    * Kyber relies on the hardness of solving the learning-with-errors problem over modules (MLWE).[2]

    Reasons for selecting ML-KEM as the post quantum algorithm relate to

        o The availability of high quality implementations: The algortihm is available via the OpenSSL library, and
          pyca/cryptography provides the necessary bindings for Python.

        o Attention the algorithm receives: Since ML-KEM is present in major protocls such as
            o TLSv1.3,
            o SSH,
            o IKEv2 / IPSEC,
            o Email (S/MIME and OpenPGP), and
            o Other major secure messaging apps (The Signal Protocol and iMessage PQ3)

          it receives the most attention from cryptanalysis efforts, and is thus the likeliest algorithm to have any
          weaknesses discovered first. Any weakness will be discovered by nation state actors independent from what the
          acdemia learns. Thus, the sooner an implementation is abandoned for insecurity, the better. And alternatively,
          the sooner it receives enough cryptanalysis to be considered secure, the better.

        o The ML-KEM-1024 public key and ciphertext are both 1568 bytes in size, and the equivalent security
          NTRUHPS4096821 has 1230 byte public key and ciphertext. Kyber's 1.27x longer public key will require 4 minutes
          of more effort for typing, but 18 minutes vs 14 minutes is not a deal breaker.

        o The main critique (mainly by djb) towards Kyber over SNTRUP has been design philosophy of favoring more
          structured design, and over the symmetric security level of ML-KEM-512. The latter does not concern TFC as
          ML-KEM-1024 has high security margin regardless of whether it's ML-KEM-1024 (254 bits), or
          NTRUHPS4096821 (270 bits).

    The correctness of the ML-KEM implementation[3] is tested by TFC unit tests. The testing is done in limited scope by
    using the official test vectors.[4]

    [1] https://pq-crystals.org/index.shtml
    [2] https://www.pqsecurity.com/wp-content/uploads/2020/07/Round-3.pdf
    [3] https://github.com/openssl/openssl/blob/master/crypto/ml_kem/ml_kem.c
        https://github.com/pyca/cryptography/blob/main/src/rust/cryptography-openssl/src/mlkem.rs
        https://github.com/pyca/cryptography/blob/main/src/cryptography/hazmat/primitives/asymmetric/mlkem.py
    [4] https://raw.githubusercontent.com/usnistgov/ACVP-Server/v1.1.0.43/gen-val/json-files/ML-KEM-encapDecap-FIPS203-tr1/internalProjection.json
        https://raw.githubusercontent.com/usnistgov/ACVP-Server/v1.1.0.43/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
    """

    @staticmethod
    def generate_private_key() -> 'MLKEM1024PrivateKey':
        """Generate the ML-KEM-1024 private key.

        On Linux, OpenSSL 4.0.1 obtains system entropy via getentropy(),
        which on glibc is implemented using the GETRANDOM syscall. OpenSSL
        can also invoke getrandom directly via syscall(__NR_getrandom, ...).

        __NR_getrandom is the architecture-specific numeric syscall ID
        represented by a human-readable constant.

        [1] https://github.com/openssl/openssl/blob/openssl-4.0.1/providers/implementations/rands/seeding/rand_unix.c#L392
        """
        return MLKEM1024PrivateKey.generate()

    @staticmethod
    def encapsulate(public_key: 'MLKEM1024PublicKey') -> tuple[MLKEMSharedKey, MLKEMCiphertextBytes]:
        """Return a generated shared secret and its ciphertext, encapsulated with contact's ML-KEM public key."""
        shared_secret_bytes, ciphertext_bytes = public_key.encapsulate()

        validate_bytes(shared_secret_bytes, label='ML-KEM shared secret', is_length=KeyLength.SYMMETRIC_KEY,           not_all_zeros=True, strict=True)
        validate_bytes(ciphertext_bytes,    label='ML-KEM ciphertext',    is_length=CryptoVarLength.ML_KEM_CIPHERTEXT, not_all_zeros=True, strict=True)

        return (MLKEMSharedKey(shared_secret_bytes),
                MLKEMCiphertextBytes(ciphertext_bytes))

    @staticmethod
    def decapsulate(private_key       : MLKEM1024PrivateKey,
                    ml_kem_ciphertext : MLKEMCiphertextBytes
                    ) -> MLKEMSharedKey:
        """Decapsulate the shared key from the ciphertext using the ML-KEM-1024 private key."""
        try:
            shared_secret_bytes = private_key.decapsulate(ml_kem_ciphertext.raw_bytes)
        except ValueError as e:
            raise CriticalError(str(e))

        validate_bytes(shared_secret_bytes, label='ML-KEM shared secret', is_length=KeyLength.SYMMETRIC_KEY, not_all_zeros=True, strict=True)

        return MLKEMSharedKey(shared_secret_bytes)
