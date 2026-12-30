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
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from tests.unittests.datagrams.helpers import ALICE, TIMESTAMP, unchecked, WORK


class TestDatagramRelayRemoveContact(unittest.TestCase):
    """Test contact and profile roles, exact framing, and parser validation."""

    def test_exact_wire_format_and_parser_preserve_both_identities(self) -> None:
        """Bind contact removal to its owning profile on the Relay link."""
        payload  = WORK.public_bytes_raw + ALICE.serialize()
        datagram = DatagramRelayRemoveContact(ALICE, WORK)
        restored = DatagramRelayRemoveContact.from_txp_rep_bytes(TIMESTAMP, payload)

        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.RELAY_COMMAND + RelayCommand.REMOVE_CONTACT + payload)
        self.assertIs(datagram.onion_pub_key, ALICE)
        self.assertIs(datagram.profile_pub_key, WORK)
        self.assertEqual(restored.onion_pub_key, ALICE)
        self.assertEqual(restored.profile_pub_key, WORK)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_constructor_rejects_wrong_identity_roles_and_timestamp_type(self) -> None:
        """Reject swapped profile/contact identities and invalid receive metadata."""
        cases = (
            (unchecked(WORK), ALICE, None, 'invalid contact public key'),
            (ALICE, unchecked(ALICE), None, 'invalid OnionPublicKeyProfile'),
            (ALICE, WORK, unchecked(0), 'invalid timestamp'),
        )

        for contact_key, profile_key, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelayRemoveContact(contact_key, profile_key, timestamp)

    def test_parser_rejects_nonexact_payload_lengths(self) -> None:
        """Require exactly one raw profile key and one encoded contact address."""
        payload = WORK.public_bytes_raw + ALICE.serialize()

        for malformed in (b'', payload[:-1], payload + b'x'):
            with self.subTest(length=len(malformed)):
                with self.assertRaisesRegex(ValidationError, 'contact_removal'):
                    DatagramRelayRemoveContact.from_txp_rep_bytes(TIMESTAMP, malformed)

    def test_parser_translates_invalid_profile_and_contact_material(self) -> None:
        """Expose stable command-specific errors for malformed wire identities."""
        with self.assertRaisesRegex(ValidationError, 'invalid OnionPublicKeyProfile'):
            DatagramRelayRemoveContact.from_txp_rep_bytes(TIMESTAMP, bytes(32) + ALICE.serialize())
        with self.assertRaisesRegex(ValidationError, 'invalid Onion Address'):
            DatagramRelayRemoveContact.from_txp_rep_bytes(TIMESTAMP, WORK.public_bytes_raw + b'a' * 56)
