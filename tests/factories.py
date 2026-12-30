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

import hashlib

from typing import Optional as O, overload, TypeVar

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.common.crypto.fingerprint import Fingerprint, FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.statics import FileReceptionMode, KexStatus
from src.common.types_custom import BoolLogMessages, BoolShowNotifications


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Deterministic Key Factories                       │
# └───────────────────────────────────────────────────────────────────────────┘

def nick_to_key(nick: str) -> bytes:
    """Produce deterministic key material from nick."""
    return hashlib.sha256(nick.encode()).digest()


def nick_to_private_key(nick: str) -> Ed25519PrivateKey:
    """Produce deterministic v3 Onion Service private key from nick."""
    return Ed25519PrivateKey.from_private_bytes(nick_to_key(nick))


def nick_to_profile_pub_key(nick: str) -> OnionPublicKeyProfile:
    """Produce a deterministic local-profile public key from nick."""
    return OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(nick_to_key(nick)))


def nick_to_contact_pub_key(nick: str) -> OnionPublicKeyContact:
    """Produce a deterministic remote-contact public key from nick."""
    private_key = OnionServicePrivateKey(nick_to_key(nick))
    return OnionPublicKeyContact(private_key.onion_pub_key.ed_25519_pub_key)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Fingerprint Factories                            │
# └───────────────────────────────────────────────────────────────────────────┘

FingerprintT = TypeVar('FingerprintT', bound=Fingerprint)


@overload
def create_fingerprint(label: str) -> FingerprintUser:
    """Create the default user-role fingerprint."""
    ...


@overload
def create_fingerprint(label: str, fingerprint_type: type[FingerprintT]) -> FingerprintT:
    """Create a fingerprint with the requested role."""
    ...


def create_fingerprint(label            : str,
                       fingerprint_type : type[Fingerprint] = FingerprintUser,
                       ) -> Fingerprint:
    """Create a deterministic real fingerprint with the requested domain role."""
    return fingerprint_type(hashlib.sha256(label.encode()).digest())


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Contact Factories                              │
# └───────────────────────────────────────────────────────────────────────────┘

def create_contact(nick                : str                      = 'Alice',
                   *,
                   profile_name        : str                      = 'Work',
                   profile_pub_key     : O[OnionPublicKeyProfile] = None,
                   kex_status          : KexStatus                = KexStatus.NONE,
                   log_messages        : BoolLogMessages          = BoolLogMessages(True),
                   file_reception      : FileReceptionMode        = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                   notifications       : BoolShowNotifications    = BoolShowNotifications(True),
                   ) -> Contact:
    """Create a deterministic real contact owned by the selected local profile."""
    owner = profile_pub_key or nick_to_profile_pub_key(profile_name)
    return Contact(onion_pub_key   = nick_to_contact_pub_key(nick),
                   nick            = Nick(nick),
                   tx_fingerprint  = create_fingerprint(f'{nick}:user'),
                   rx_fingerprint  = create_fingerprint(f'{nick}:contact', FingerprintContact),
                   kex_status      = kex_status,
                   log_messages    = log_messages,
                   file_reception  = file_reception,
                   notifications   = notifications,
                   profile_pub_key = owner)
