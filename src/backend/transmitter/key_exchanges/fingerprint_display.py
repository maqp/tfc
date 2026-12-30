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

from src.common.crypto.fingerprint import Fingerprint
from src.common.utils.encoding import b10encode
from src.common.utils.strings import split_string


@dataclass(frozen=True, slots=True)
class FingerprintDisplay:
    """Human-comparable fingerprints emitted by a contact key exchange."""
    user    : str
    contact : str


def format_fingerprint(fingerprint: Fingerprint) -> str:
    """Group a fingerprint into rows for manual comparison."""
    base_10_fingerprint = b10encode(fingerprint)[:(3 * 5 * 5)]
    fingerprint_rows    = split_string(base_10_fingerprint, item_len=(5 * 5))

    return '\n'.join(' '.join(split_string(row, item_len=5)) for row in fingerprint_rows)
