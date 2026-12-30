#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC package initialization.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.

---

This module contains TFC's cryptographic functions. Most algorithms are
based on the ChaCha stream cipher by Daniel J. Bernstein (djb).

Curve448-Goldilocks
└─ X448 key exchange

Module lattices
└─ Module Learning With Errors (MLWE)
   └─ ML-KEM-1024

ChaCha-derived primitives
├─ BLAKE2b cryptographic hash function
│  └─ Argon2id password hashing function
└─ ChaCha20 stream cipher
   ├─ XChaCha20-Poly1305 AEAD (IETF variant)
   └─ Linux kernel primary DRNG
"""
