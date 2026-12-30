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

import base64
import unittest

from datetime import datetime

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.pt_ct import MulticastFileCT
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, FieldLength
from src.common.utils.encoding import int_to_bytes
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast, FILE_MAX_FRAGMENT_COUNT, FILE_MIN_CIPHERTEXT_LENGTH, MAX_FILE_RECIPIENTS

_checks = unittest.TestCase()


TIMESTAMP = datetime(2026, 8, 24, 12, 30)
CONTACT_A = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(b'\x11' * 32))
CONTACT_B = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(b'\x22' * 32))
PROFILE_ID = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(b'\x33' * 32))
FILE_BYTES = b'f' * (FILE_MIN_CIPHERTEXT_LENGTH + 55)


def _txp_payload(datagram: DatagramFileMulticast) -> bytes:
    return datagram.to_txp_rep_bytes()[FieldLength.DATAGRAM_HEADER:]


def _rxp_payload(datagram: DatagramFileMulticastFragment) -> bytes:
    prefix_length = FieldLength.DATAGRAM_HEADER + FieldLength.TIMESTAMP_LONG
    return datagram.to_rep_rxp_bytes()[prefix_length:]


def test_source_round_trip_preserves_profile_framing() -> None:
    outgoing = DatagramFileMulticast(MulticastFileCT(FILE_BYTES),
                                     [CONTACT_A, CONTACT_B],
                                     profile_pub_key=PROFILE_ID)
    at_relay = DatagramFileMulticast.from_txp_rep_bytes(TIMESTAMP, _txp_payload(outgoing))

    _checks.assertEqual(at_relay.recipient_pub_keys, (CONTACT_A, CONTACT_B))
    _checks.assertEqual(at_relay.profile_pub_key, PROFILE_ID)
    _checks.assertEqual(at_relay.ts, TIMESTAMP)
    _checks.assertEqual(at_relay.file_ct.ct_bytes, FILE_BYTES)


def test_server_round_trip_requires_exact_base85_encoding_and_valid_address() -> None:
    datagram = DatagramFileMulticast(MulticastFileCT(FILE_BYTES),
                                     pub_key_contact=CONTACT_A,
                                     timestamp=TIMESTAMP)
    packet = datagram.to_server_b85()
    restored = DatagramFileMulticast.from_server_b85(
        TIMESTAMP,
        packet[FieldLength.DATAGRAM_HEADER:])

    _checks.assertEqual(packet[:FieldLength.DATAGRAM_HEADER], bytes(DatagramHeader.FILE))
    _checks.assertEqual(restored.pub_key_contact, CONTACT_A)
    _checks.assertEqual(restored.file_ct.ct_bytes, FILE_BYTES)

    with pytest.raises(ValidationError):
        DatagramFileMulticast.from_server_b85(TIMESTAMP, b'~')

    invalid_address = base64.b85encode(b'!' * FieldLength.ONION_ADDRESS + FILE_BYTES)
    with pytest.raises(ValidationError, match='Onion Address'):
        DatagramFileMulticast.from_server_b85(TIMESTAMP, invalid_address)


def test_fragment_round_trip_reassembles_out_of_order_and_preserves_profile() -> None:
    file_bytes = FILE_BYTES * 5
    datagram = DatagramFileMulticast(MulticastFileCT(file_bytes),
                                     pub_key_contact=CONTACT_A,
                                     timestamp=TIMESTAMP,
                                     profile_pub_key=PROFILE_ID)
    serialized_fragments = datagram.to_fragments(fragment_size=75)
    parsed_fragments = [DatagramFileMulticastFragment.from_rep_rxp_bytes(
        TIMESTAMP,
        _rxp_payload(fragment))
        for fragment in serialized_fragments]
    restored = DatagramFileMulticast.from_fragments(tuple(reversed(parsed_fragments)))

    _checks.assertEqual(restored.pub_key_contact, CONTACT_A)
    _checks.assertEqual(restored.profile_pub_key, PROFILE_ID)
    _checks.assertEqual(restored.ts, TIMESTAMP)
    _checks.assertEqual(restored.file_ct.ct_bytes, file_bytes)


def test_fragment_reassembly_rejects_invalid_collection_and_checksum() -> None:
    with pytest.raises(ValidationError, match='sequence'):
        DatagramFileMulticast.from_fragments(b'not fragments')  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match='invalid item'):
        DatagramFileMulticast.from_fragments([object()])  # type: ignore[list-item]

    checksum = blake2b(CONTACT_A.serialize() + FILE_BYTES)
    first = DatagramFileMulticastFragment(CONTACT_A, 1, 2, FILE_BYTES[:48], timestamp=TIMESTAMP, profile_pub_key=PROFILE_ID)
    final = DatagramFileMulticastFragment(CONTACT_A, 2, 2, FILE_BYTES[48:], checksum, TIMESTAMP, PROFILE_ID)

    with pytest.raises(ValidationError, match='incomplete'):
        DatagramFileMulticast.from_fragments([first])

    corrupt_final = DatagramFileMulticastFragment(CONTACT_A,
                                                   2,
                                                   2,
                                                   FILE_BYTES[48:],
                                                   b'\x00' * len(checksum),
                                                   TIMESTAMP,
                                                   PROFILE_ID)
    with pytest.raises(ValidationError, match='checksum mismatch'):
        DatagramFileMulticast.from_fragments([first, corrupt_final])

    _checks.assertEqual(DatagramFileMulticast.from_fragments([final, first]).file_ct.ct_bytes, FILE_BYTES)


def test_fragment_bounds_are_enforced_before_splitting_or_caching() -> None:
    with pytest.raises(ValidationError):
        DatagramFileMulticastFragment(CONTACT_A,
                                      1,
                                      FILE_MAX_FRAGMENT_COUNT + 1,
                                      b'x',
                                      timestamp       = TIMESTAMP,
                                      profile_pub_key = PROFILE_ID)
    with pytest.raises(ValidationError, match='must be integers'):
        DatagramFileMulticastFragment(CONTACT_A, True, 1, b'x', b'\x00' * 32, TIMESTAMP, PROFILE_ID)

    datagram = DatagramFileMulticast(MulticastFileCT(FILE_BYTES * 5),
                                     pub_key_contact = CONTACT_A,
                                     timestamp       = TIMESTAMP,
                                     profile_pub_key = PROFILE_ID)
    with pytest.raises(ValidationError, match='too many fragments'):
        datagram.to_fragments(fragment_size=1)


def test_source_parser_rejects_bad_counts_addresses_and_profile_prefixes() -> None:
    ciphertext = MulticastFileCT(FILE_BYTES)
    duplicate_payload = _txp_payload(DatagramFileMulticast(
        ciphertext, [CONTACT_A, CONTACT_B], profile_pub_key=PROFILE_ID))
    profile_prefix_length = 1 + 32
    duplicate_payload = (duplicate_payload[:profile_prefix_length + FieldLength.ENCODED_INTEGER]
                         + CONTACT_A.serialize()
                         + CONTACT_A.serialize()
                         + FILE_BYTES)

    invalid_cases = [
        b'',
        b'\x01' + PROFILE_ID.serialize(),
        bytes([1]) + PROFILE_ID.public_bytes_raw + int_to_bytes(0) + CONTACT_A.serialize() + FILE_BYTES,
        bytes([1]) + PROFILE_ID.public_bytes_raw + int_to_bytes(MAX_FILE_RECIPIENTS + 1) + CONTACT_A.serialize() + FILE_BYTES,
        bytes([1]) + PROFILE_ID.public_bytes_raw + int_to_bytes(1) + CONTACT_A.serialize() + FILE_BYTES[:FILE_MIN_CIPHERTEXT_LENGTH - 1],
        bytes([1]) + PROFILE_ID.public_bytes_raw + int_to_bytes(1) + b'!' * FieldLength.ONION_ADDRESS + FILE_BYTES,
        duplicate_payload,
    ]
    for payload in invalid_cases:
        with pytest.raises(ValidationError):
            DatagramFileMulticast.from_txp_rep_bytes(TIMESTAMP, payload)


def test_constructor_rejects_invalid_state_and_serializers_require_stage_fields() -> None:
    with pytest.raises(ValidationError, match='ciphertext type'):
        DatagramFileMulticast(FILE_BYTES)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        DatagramFileMulticast(MulticastFileCT(FILE_BYTES[:FILE_MIN_CIPHERTEXT_LENGTH - 1]))
    with pytest.raises(ValidationError, match='duplicate'):
        DatagramFileMulticast(MulticastFileCT(FILE_BYTES), [CONTACT_A, CONTACT_A])

    stage_free = DatagramFileMulticast(MulticastFileCT(FILE_BYTES))
    with pytest.raises(ValidationError, match='missing recipients'):
        stage_free.to_txp_rep_bytes()
    with pytest.raises(ValidationError, match='missing timestamp'):
        stage_free.to_rep_rxp_bytes()
    with pytest.raises(ValidationError, match='selected contact'):
        stage_free.to_server_b85()
