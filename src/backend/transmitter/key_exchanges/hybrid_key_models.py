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

from src.common.statics import PublicKeyEncoding


@dataclass(frozen=True, slots=True)
class MLKEM1024X448PublicKeyDisplay:
    """Trusted hybrid public-key values presented during contact setup."""
    contact_nick                  : str
    user_address                  : str
    contact_address               : str
    key                           : str
    contact_public_key            : str   = ''
    contact_public_key_encoding   : bytes = PublicKeyEncoding.BASE32
    contact_public_key_is_partial : bool  = False
    contact_types_key_first       : bool  = False
