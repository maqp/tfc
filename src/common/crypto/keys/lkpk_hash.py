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

from src.common.crypto.algorithms.blake2b import blake2b

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey


class LKPKHash:
    """The Local Key Protection Key (LKPK) hash.

    This value is used to scan outgoing packets for the LKPK
    with the equality check. Thus, the hash contained here is immutable,
    and the preimage is discarded at object generation.
    """

    def __init__(self, lkpk_hash: bytes) -> None:
        """Create new LKPKHash object."""
        self.__lkpk_hash = lkpk_hash

    def __eq__(self, other: object) -> bool:
        """Return true if two objects are equal."""
        if not isinstance(other, LKPKHash):
            return False
        return self.__lkpk_hash == other.__lkpk_hash

    def __ne__(self, other: object) -> bool:
        """Return true if two objects are not equal."""
        return not (self == other)

    def __hash__(self) -> int:
        """Get the hashed version of the object."""
        return hash(self.__lkpk_hash)

    @staticmethod
    def from_local_key_protection_key(local_key_protection_key: 'LocalKeyProtectionKey') -> 'LKPKHash':
        """Create new LKPKHash from the LocalKeyProtectionKey object."""
        return LKPKHash(blake2b(local_key_protection_key.raw_bytes))

    @property
    def lkpk_bytes(self) -> bytes:
        """Return the Local Key Protection Key hash bytes."""
        return self.__lkpk_hash
