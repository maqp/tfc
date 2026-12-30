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

from typing import Any
from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.argon2_salt import Argon2Salt
from src.common.exceptions import ValidationError
from src.common.statics import KeyLength


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

VALID_SALT = b's' * KeyLength.ARGON2_SALT


def unchecked(value: object) -> Any:
    """Return a deliberately invalid runtime value without static narrowing."""
    return value


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                Argon2 Salt                                │
# └───────────────────────────────────────────────────────────────────────────┘

class TestArgon2Salt(unittest.TestCase):
    """Test creation, validation, and fail-closed access to Argon2 salts."""

    @mock.patch('src.common.crypto.argon2_salt.csprng', return_value=VALID_SALT)
    def test_missing_salt_generates_the_required_number_of_bytes(self, mock_csprng: MagicMock) -> None:
        """Generate fresh salt material when the caller does not supply it."""
        salt = Argon2Salt()

        self.assertEqual(salt.salt_bytes, VALID_SALT)
        mock_csprng.assert_called_once_with(KeyLength.ARGON2_SALT)

    @mock.patch('src.common.crypto.argon2_salt.csprng')
    def test_explicit_salt_is_preserved_without_random_generation(self, mock_csprng: MagicMock) -> None:
        """Store valid caller-provided salt bytes unchanged."""
        salt = Argon2Salt(VALID_SALT)

        self.assertEqual(salt.salt_bytes, VALID_SALT)
        mock_csprng.assert_not_called()

    def test_invalid_salt_type_and_length_are_rejected(self) -> None:
        """Reject non-bytes and every incorrectly sized explicit salt."""
        invalid_salts = (unchecked('s' * KeyLength.ARGON2_SALT),
                         b's' * (KeyLength.ARGON2_SALT - 1),
                         b's' * (KeyLength.ARGON2_SALT + 1))

        for invalid_salt in invalid_salts:
            with self.subTest(invalid_salt=invalid_salt):
                with self.assertRaises(ValidationError):
                    Argon2Salt(invalid_salt)

    def test_missing_internal_salt_state_raises_critical_error(self) -> None:
        """Fail closed if an initialized salt object loses its byte state."""
        salt = Argon2Salt(VALID_SALT)
        salt.__dict__['_Argon2Salt__salt_bytes'] = None

        with self.assertRaises(SystemExit):
            _ = salt.salt_bytes


if __name__ == '__main__':
    unittest.main()
