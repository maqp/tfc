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

from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, RelayCommand
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


class TestDatagramRelayAddContact(unittest.TestCase):
    """Test contact identity, optional hybrid role, framing, and validation."""

    def test_three_role_states_have_exact_wire_formats_and_round_trip(self) -> None:
        """Preserve absent, contact-key, and user-key hybrid role preferences."""
        for role, role_bytes in ((None, b''), (False, b'\x00'), (True, b'\x01')):
            with self.subTest(role=role):
                payload  = WORK.public_bytes_raw + ALICE.serialize() + role_bytes
                datagram = DatagramRelayAddContact(ALICE, WORK, role)
                restored = DatagramRelayAddContact.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 DatagramHeader.RELAY_COMMAND + RelayCommand.ADD_NEW_CONTACT + payload)
                self.assertIs(datagram.onion_pub_key, ALICE)
                self.assertIs(datagram.profile_pub_key, WORK)
                self.assertIs(datagram.use_user_pubkey_and_contact_ct, role)
                self.assertEqual(restored.onion_pub_key, ALICE)
                self.assertEqual(restored.profile_pub_key, WORK)
                self.assertIs(restored.use_user_pubkey_and_contact_ct, role)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_wrong_roles_and_metadata_types(self) -> None:
        """Reject swapped identities and wrong types for optional fields."""
        cases = (
            (unchecked(WORK), ALICE,              None, None,         'invalid contact public key'),
            (ALICE,           unchecked(ALICE),   None, None,         'invalid OnionPublicKeyProfile'),
            (ALICE,           WORK, unchecked(1), None,               'invalid hybrid-key role'),
            (ALICE,           WORK,               None, unchecked(0), 'invalid timestamp'),
        )

        for contact_key, profile_key, role, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayAddContact(contact_key, profile_key, role, timestamp)

    def test_parser_rejects_truncated_and_extended_payloads(self) -> None:
        """Accept only the fixed identities with zero or one role byte."""
        payload = WORK.public_bytes_raw + ALICE.serialize()

        for malformed in (b'', payload[:-1], payload + b'\x00x'):
            with self.subTest(length=len(malformed)):
                with self.assertRaisesRegex(ValidationError, 'contact_addition'):
                    DatagramRelayAddContact.from_txp_rep_bytes(TIMESTAMP, malformed)

    def test_parser_rejects_invalid_profile_contact_and_role_fields(self) -> None:
        """Translate invalid identity errors and reject unexpected role bytes."""
        with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile'):
            DatagramRelayAddContact.from_txp_rep_bytes(TIMESTAMP, bytes(32) + ALICE.serialize())
        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramRelayAddContact.from_txp_rep_bytes(TIMESTAMP, WORK.public_bytes_raw + b'a' * 56)
        with self.assertRaisesRegex(ValidationError, 'invalid hybrid-key role'):
            DatagramRelayAddContact.from_txp_rep_bytes(
                TIMESTAMP, WORK.public_bytes_raw + ALICE.serialize() + b'\x02')
