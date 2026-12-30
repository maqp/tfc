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

from datetime import datetime
from typing import Any

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


TIMESTAMP       = datetime(2024, 1, 2, 3, 4, 5, 120000)
TIMESTAMP_BYTES = (2024010203040512).to_bytes(8)

ALICE       = nick_to_contact_pub_key('Alice')
BOB         = nick_to_contact_pub_key('Bob')
WORK        = nick_to_profile_pub_key('Work')
CYPHERPUNKS = nick_to_profile_pub_key('Cypherpunks')


def unchecked(value: object) -> Any:
    """Return an intentionally invalid runtime value without static narrowing."""
    return value


def contact(name: str) -> OnionPublicKeyContact:
    """Return a deterministic remote contact identity."""
    return nick_to_contact_pub_key(name)


def profile(name: str) -> OnionPublicKeyProfile:
    """Return a deterministic local profile identity."""
    return nick_to_profile_pub_key(name)
