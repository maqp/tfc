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

from datetime import datetime

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, FieldLength
from src.common.utils.encoding import ts_to_bytes
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember, WHOIS_PROFILE_ID_LENGTH, WHOIS_PROFILE_PAYLOAD_LENGTH

_checks = unittest.TestCase()


def _profile(seed: int = 0xa1) -> OnionPublicKeyProfile:
    """Return a deterministic profile identity."""
    return OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(bytes([seed]) * 32))


def _contact(seed: int = 0xb1) -> OnionPublicKeyContact:
    """Return a deterministic contact identity."""
    private_key = OnionServicePrivateKey(bytes([seed]) * 32)
    return OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(private_key.onion_pub_key.public_bytes_raw))


def _payload(datagram: DatagramWhoisGroupMember) -> bytes:
    """Remove the Receiver datagram header and timestamp."""
    prefix_length = FieldLength.DATAGRAM_HEADER + FieldLength.TIMESTAMP_LONG
    return datagram.to_rep_rxp_bytes()[prefix_length:]


def test_profile_scoped_whois_round_trip() -> None:
    timestamp = datetime.now()
    profile, contact = _profile(), _contact()
    datagram = DatagramWhoisGroupMember(contact, timestamp, profile)

    serialized = datagram.to_rep_rxp_bytes()
    restored = DatagramWhoisGroupMember.from_rep_rxp_bytes(timestamp, _payload(datagram))

    _checks.assertEqual(serialized, bytes(DatagramHeader.WHOIS_GROUP_MEMBER)
                          + ts_to_bytes(timestamp)
                          + profile.public_bytes_raw
                          + contact.serialize())
    _checks.assertEqual(restored.pub_key_contact, contact)
    _checks.assertEqual(restored.profile_pub_key, profile)


@pytest.mark.parametrize('payload', [
    b'',
    bytes(WHOIS_PROFILE_PAYLOAD_LENGTH - 1),
    bytes(WHOIS_PROFILE_PAYLOAD_LENGTH + 1),
])
def test_whois_rejects_invalid_payload_length(payload: bytes) -> None:
    with pytest.raises(ValidationError, match='invalid length'):
        DatagramWhoisGroupMember.from_rep_rxp_bytes(datetime.now(), payload)


def test_whois_rejects_old_prefixed_payload() -> None:
    profile, contact = _profile(), _contact()
    payload = b'\x01' + _payload(DatagramWhoisGroupMember(contact, datetime.now(), profile))

    with pytest.raises(ValidationError, match='invalid length'):
        DatagramWhoisGroupMember.from_rep_rxp_bytes(datetime.now(), payload)


def test_whois_rejects_invalid_profile_and_contact_identities() -> None:
    profile, contact = _profile(), _contact()
    payload = bytearray(_payload(DatagramWhoisGroupMember(contact, datetime.now(), profile)))
    payload[:WHOIS_PROFILE_ID_LENGTH] = bytes(WHOIS_PROFILE_ID_LENGTH)

    with pytest.raises(ValidationError):
        DatagramWhoisGroupMember.from_rep_rxp_bytes(datetime.now(), bytes(payload))

    with pytest.raises(ValidationError, match='invalid Onion Address'):
        DatagramWhoisGroupMember.from_rep_rxp_bytes(
            datetime.now(),
            profile.public_bytes_raw + b'!' * FieldLength.ONION_ADDRESS)


@pytest.mark.parametrize(('identity', 'timestamp'), [
    ('not-a-contact', datetime.now()),
    (_contact(), None),
])
def test_whois_rejects_invalid_constructor_fields(identity: object, timestamp: object) -> None:
    with pytest.raises(ValidationError):
        DatagramWhoisGroupMember(identity, timestamp, _profile())  # type: ignore[arg-type]


def test_whois_rejects_unsupported_direction() -> None:
    datagram = DatagramWhoisGroupMember(_contact(), datetime.now(), _profile())

    with pytest.raises(NotImplementedError):
        datagram.to_txp_rep_bytes()
    with pytest.raises(NotImplementedError):
        DatagramWhoisGroupMember.from_txp_rep_bytes(datetime.now(), b'')
