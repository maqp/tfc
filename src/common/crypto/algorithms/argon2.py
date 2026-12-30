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

from typing import TYPE_CHECKING

import argon2

from src.common.crypto.argon2_salt import Argon2Salt
from src.common.statics import KeyLength
from src.common.types_custom import IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.common.utils.security import get_available_memory
from src.common.utils.validators import validate_bytes, validate_type

if TYPE_CHECKING:
    from src.common.crypto.password import Password


def require_psk_memory(memory_cost: IntArgon2MemoryCost) -> None:
    """Reject PSK costs that exceed the RAM currently available to Argon2."""
    if memory_cost > get_available_memory():
        raise RuntimeError('Not enough available memory for PSK key derivation.')


def argon2_kdf(password    : 'Password',           # Password to derive the key from
               salt        : Argon2Salt,           # Salt to derive the key from
               time_cost   : IntArgon2TimeCost,    # Number of iterations
               memory_cost : IntArgon2MemoryCost,  # Amount of memory to use (in KiB)
               parallelism : IntArgon2Parallelism,  # Number of lanes to use
               *,
               strict      : bool = True           # Exit on Argon2 failure for local key derivation.
               ) -> bytes:
    """Derive an encryption key from password and salt using Argon2id.

    Argon2 is a password hashing function designed by Alex Biryukov,
    Daniel Dinu, and Dmitry Khovratovich from the University of
    Luxembourg. The algorithm is the winner of the 2015 Password Hashing
    Competition (PHC).

    For more details, see
      https://password-hashing.net/
      https://en.wikipedia.org/wiki/Argon2

    The reasons for using Argon2 in TFC include

        o PBKDF2 and bcrypt are not memory-hard, thus they are weak
          against massively parallel computing attacks with
          FPGAs/GPUs/ASICs.[1; p.2]

        o scrypt is very complex as it 'combines two independent
          cryptographic primitives (the SHA256 hash function, and
          the Salsa20/8 core operation), and four generic operations
          (HMAC, PBKDF2, Block-Mix, and ROMix).'[2; p.10]
              Furthermore, scrypt is 'vulnerable to trivial time-memory
          trade-off (TMTO) attacks that allows compact implementations
          with the same energy cost.'[1; p.2]

        o Out of all the PHC finalists, only Catena and Argon2i offer
          complete cache-timing resistance by using data-independent
          memory access. Catena does not support parallelism[2; p.49],
          thus if it later turns out TFC needs stronger protection from
          cache-timing attacks, the selection of Argon2 (that always
          supports parallelism) is ideal, as switching from Argon2id
          to Argon2i is trivial.

        o Algorithms like the Balloon hash function[3] that has provable
          memory hardness do not have robust implementations.

    The purpose of Argon2 is to stretch a password into a 256-bit key.
    Argon2 features a slow, memory-hard hash function that consumes
    computational resources of an attacker that attempts a dictionary
    or a brute force attack.

    A random salt prevents rainbow-table attacks and forces each attack
    to target an individual compromised TFC endpoint or PSK export.

    The Argon2 version used is the Argon2id, that is the current
    recommendation of RFC 9106. Argon2id uses data-independent
    memory access for the first half of the first iteration, and
    data-dependent memory access for the rest. This provides a lot of
    protection against TMTO attacks which is great because most of the
    expected attacks are against physically compromised data storage
    devices where the encrypted data is at rest.
        Argon2id also adds some security against side-channel attacks
    that malicious code injected to the Destination Computer might
    perform. Considering these two attacks, Argon2id is the most secure
    choice.

    The correctness of the Argon2id implementation[5] is tested by TFC
    unit tests. The testing is done by comparing the output of the
    argon2_cffi library with the output of the Argon2 reference
    command-line utility under randomized input parameters.

      [1] https://github.com/P-H-C/phc-winner-argon2/blob/master/argon2-specs.pdf
      [2] https://password-hashing.net/submissions/specs/Catena-v5.pdf
      [3] https://crypto.stanford.edu/balloon/
      [4] https://datatracker.ietf.org/doc/html/rfc9106#name-recommendations
      [5] https://github.com/P-H-C/phc-winner-argon2
          https://github.com/hynek/argon2_cffi
    """
    from src.common.crypto.password import Password
    from src.common.exceptions import CriticalError

    validate_type(label='Argon2 salt', purported_type=salt,     expected_type=Argon2Salt)
    validate_type(label='password',    purported_type=password, expected_type=Password)

    try:
        key = argon2.low_level.hash_secret_raw(secret      = password.to_bytes(),
                                               salt        = salt.salt_bytes,
                                               time_cost   = time_cost,
                                               memory_cost = memory_cost,
                                               parallelism = parallelism,
                                               hash_len    = KeyLength.SYMMETRIC_KEY,
                                               type        = argon2.Type.ID)  # type: bytes

    except argon2.exceptions.Argon2Error as error:
        if strict:
            raise CriticalError(str(error)) from error
        raise

    validate_bytes(key, label='key', is_length=KeyLength.SYMMETRIC_KEY, not_all_zeros=True, strict=True)

    return key
