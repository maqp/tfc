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

from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.common.types_custom import BoolIsOnline
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from tests.unittests.datagrams.helpers import ALICE, CYPHERPUNKS, TIMESTAMP, TIMESTAMP_BYTES, unchecked, WORK


class TestDatagramContactOnlineStatus(unittest.TestCase):
    """Test contact status identity binding, framing, and validation."""

    def test_status_exposes_identity_and_exact_wire_format(self) -> None:
        """Serialize a profile-owned Relay observation with its timestamp and status."""
        datagram = DatagramContactOnlineStatus(ALICE, BoolIsOnline(True), TIMESTAMP, WORK)

        self.assertIs(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.CONTACT_STATUS)
        self.assertIs(datagram.pub_key_contact,  ALICE)
        self.assertEqual(datagram.onion_address, ALICE.onion_address)
        self.assertTrue(datagram.is_online)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertEqual(datagram.uid, str(WindowUID.for_profile_contact(WORK, ALICE)))
        self.assertEqual(datagram.to_rep_rxp_bytes(),
                         DatagramHeader.CONTACT_STATUS + TIMESTAMP_BYTES
                         + WORK.public_bytes_raw
                         + ALICE.serialize() + b'\x01')

    def test_profiled_status_round_trips_for_both_boolean_values(self) -> None:
        """Preserve the profile scope and online status from the wire."""
        for is_online in (False, True):
            with self.subTest(is_online=is_online):
                payload = (WORK.public_bytes_raw
                           + ALICE.serialize()
                           + bytes([is_online]))

                restored = DatagramContactOnlineStatus.from_rep_rxp_bytes(TIMESTAMP, payload)

                self.assertEqual(restored.pub_key_contact, ALICE)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertIs(restored.is_online,          is_online)
                self.assertIs(restored.ts,                 TIMESTAMP)
                self.assertEqual(restored.to_rep_rxp_bytes(),
                                 DatagramHeader.CONTACT_STATUS + TIMESTAMP_BYTES + payload)

    def test_profile_scope_participates_in_the_contact_uid(self) -> None:
        """Give the same remote contact a distinct conversation ID per profile."""
        work = DatagramContactOnlineStatus(ALICE, BoolIsOnline(False), TIMESTAMP, WORK)
        cypherpunks = DatagramContactOnlineStatus(ALICE, BoolIsOnline(False), TIMESTAMP, CYPHERPUNKS)

        self.assertEqual(work.uid, str(WindowUID.for_profile_contact(WORK, ALICE)))
        self.assertEqual(cypherpunks.uid, str(WindowUID.for_profile_contact(CYPHERPUNKS, ALICE)))
        self.assertNotEqual(work.uid, cypherpunks.uid)

    def test_constructor_rejects_invalid_typed_fields(self) -> None:
        """Accept only contact/profile roles, booleans, and real timestamps."""
        cases = ((unchecked(WORK),  True,         TIMESTAMP, WORK,  'contact key'),
                 (ALICE,            True,         TIMESTAMP, ALICE, 'profile key'),
                 (ALICE,            unchecked(1), TIMESTAMP, WORK,  'must be boolean'),
                 (ALICE,            True,         None,      WORK,  'timestamp'))

        for contact_key, is_online, timestamp, profile_key, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramContactOnlineStatus(contact_key, unchecked(is_online),
                                                unchecked(timestamp), unchecked(profile_key))

    def test_parser_rejects_invalid_framing_identity_and_status(self) -> None:
        """Reject malformed values received from the Relay link."""
        contact_status = ALICE.serialize() + b'\x01'
        profiled = WORK.public_bytes_raw + contact_status
        cases = ((profiled[:-1],                    'invalid length'),
                 (profiled + b'x',                  'invalid length'),
                 (b'\x01' + profiled,               'invalid length'),
                 (bytes(32) + profiled[32:],        'all zeroes'),
                 (profiled[:-1] + b'\x02',          '0x00 or 0x01'))

        for payload, message in cases:
            with self.subTest(message=message, length=len(payload)):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramContactOnlineStatus.from_rep_rxp_bytes(TIMESTAMP, payload)

        invalid_contact = profiled[:32] + b'a' * 56 + b'\x01'
        with self.assertRaises(CheckInputError):
            DatagramContactOnlineStatus.from_rep_rxp_bytes(TIMESTAMP, invalid_contact)

    def test_transmitter_to_relay_direction_is_unsupported(self) -> None:
        """Reject contact status traffic on the wrong transport direction."""
        datagram = DatagramContactOnlineStatus(ALICE, BoolIsOnline(True), TIMESTAMP, WORK)

        with self.assertRaises(NotImplementedError):
            datagram.to_txp_rep_bytes()
        with self.assertRaises(NotImplementedError):
            DatagramContactOnlineStatus.from_txp_rep_bytes(TIMESTAMP, b'')
