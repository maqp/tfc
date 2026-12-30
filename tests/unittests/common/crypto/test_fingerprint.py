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

from typing import cast

import pytest

from src.common.crypto.fingerprint import Fingerprint, FingerprintContact, FingerprintUser
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength

_checks = unittest.TestCase()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Fingerprints                                │
# └───────────────────────────────────────────────────────────────────────────┘

@pytest.mark.parametrize('fingerprint_type', [Fingerprint, FingerprintUser, FingerprintContact])
def test_fingerprint_accepts_exact_bytes(fingerprint_type: type[Fingerprint]) -> None:
    """Accept exact-length fingerprint bytes for every supported fingerprint role."""
    fingerprint_bytes = b'f' * CryptoVarLength.FINGERPRINT

    _checks.assertEqual(fingerprint_type(fingerprint_bytes).to_bytes(), fingerprint_bytes)


@pytest.mark.parametrize('fingerprint_bytes', [b'',
                                               b'f' * (CryptoVarLength.FINGERPRINT - 1),
                                               b'f' * (CryptoVarLength.FINGERPRINT + 1),
                                               bytearray(CryptoVarLength.FINGERPRINT),
                                               object()])
def test_fingerprint_rejects_invalid_type_or_length(fingerprint_bytes: object) -> None:
    """Reject non-bytes and byte strings outside the fixed fingerprint length."""
    with pytest.raises(ValidationError):
        Fingerprint(cast(bytes, fingerprint_bytes))


def test_zero_fingerprint_remains_valid() -> None:
    """Create the zero fingerprint used when verification is unavailable."""
    _checks.assertEqual(Fingerprint.generate_zero_fp().to_bytes(), bytes(CryptoVarLength.FINGERPRINT))
