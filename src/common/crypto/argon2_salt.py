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

from typing import cast, Optional as O

from src.common.crypto.algorithms.csprng import csprng
from src.common.exceptions import CriticalError
from src.common.statics import KeyLength
from src.common.utils.validators import validate_bytes


class Argon2Salt:
    """The Argon2 salt object."""

    LENGTH = KeyLength.ARGON2_SALT

    def __init__(self, salt_bytes: O[bytes]=None) -> None:
        """Create new Argon2Salt object."""
        if salt_bytes is None:
            salt_bytes = csprng(self.LENGTH)
        else:
            validate_bytes(salt_bytes, is_length=self.LENGTH)

        self.__salt_bytes = salt_bytes

    @property
    def salt_bytes(self) -> bytes:
        """Return the salt bytes."""
        salt_bytes = cast(O[bytes], self.__salt_bytes)
        if salt_bytes is None:
            raise CriticalError('Salt bytes not set.')

        return salt_bytes


class PSKArgon2Salt(Argon2Salt):
    """The 16-byte Argon2 salt stored in a PSK export."""
    LENGTH = KeyLength.PSK_ARGON2_SALT
