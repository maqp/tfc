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
from typing import cast, Optional as O
from unittest.mock import patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from tests.unittests.datagrams.helpers import ALICE, BOB, contact, CYPHERPUNKS, TIMESTAMP, WORK


class TestDatagramMigrationResponse(unittest.TestCase):
    """Protect response routing, local acknowledgements and delivery-code privacy."""

    def test_local_wire_format_and_two_address_fan_out_preserve_profile_and_code(self) -> None:
        """Deliver to old and new accounts in order under the responding profile."""
        for profile, old, new in ((WORK, ALICE, BOB), (CYPHERPUNKS, BOB, ALICE)):
            public_payload = (profile.onion_address.encode('ascii')
                              + old.onion_address.encode('ascii') + new.onion_address.encode('ascii'))
            for code_bytes in (None, b'\x00', b'\xff'):
                with self.subTest(profile=profile, old=old, new=new, code=code_bytes):
                    code     = None if code_bytes is None else ConfirmationCode(code_bytes)
                    payload  = public_payload + (b'' if code_bytes is None else code_bytes)
                    datagram = DatagramMigrationResponse(profile, old, new, confirmation_code=code)
                    restored = DatagramMigrationResponse.from_txp_rep_bytes(TIMESTAMP, payload)

                    self.assertEqual(len(payload), 168 + (0 if code_bytes is None else 1))
                    self.assertEqual(datagram.to_txp_rep_bytes(), b'B' + payload)
                    self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.MIGRATION_RESPONSE) + payload)
                    self.assertIs(datagram.profile_pub_key, profile)
                    self.assertIs(datagram.existing_address, old)
                    self.assertIs(datagram.new_address, new)
                    self.assertIs(datagram.confirmation_code, code)
                    self.assertEqual(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.MIGRATION_RESPONSE)
                    self.assertTrue(datagram.is_from_user)
                    self.assertEqual([item.pub_key_contact for item in restored], [old, new])
                    for item in restored:
                        self.assertIs(type(item), DatagramMigrationResponse)
                        self.assertIsInstance(item.profile_pub_key, OnionPublicKeyProfile)
                        self.assertIsInstance(item.existing_address, OnionPublicKeyContact)
                        self.assertIsInstance(item.new_address, OnionPublicKeyContact)
                        self.assertEqual(item.profile_pub_key, profile)
                        self.assertEqual(item.existing_address, old)
                        self.assertEqual(item.new_address, new)
                        self.assertEqual(item.confirmation_code, code)
                        self.assertIs(item.ts, TIMESTAMP)
                        self.assertEqual(item.to_txp_rep_bytes(), datagram.to_txp_rep_bytes())

    def test_selected_recipient_and_timestamp_do_not_change_local_wire_output(self) -> None:
        """Select either addressed account without altering the response record."""
        for recipient in (ALICE, BOB):
            with self.subTest(recipient=recipient):
                datagram = DatagramMigrationResponse(WORK, ALICE, BOB, recipient, TIMESTAMP)
                self.assertIs(datagram.pub_key_contact, recipient)
                self.assertIs(datagram.ts, TIMESTAMP)
                self.assertEqual(datagram.to_txp_rep_bytes(),
                                 DatagramMigrationResponse(WORK, ALICE, BOB).to_txp_rep_bytes())

    def test_unchanged_address_with_code_creates_one_local_copy_and_cannot_be_forwarded(self) -> None:
        """Acknowledge local delivery once while blocking output to a contact server."""
        same_address = OnionPublicKeyContact.from_onion_address(ALICE.onion_address)
        self.assertIsNot(same_address, ALICE)
        for code_bytes in (b'\x00', b'\xff'):
            with self.subTest(code=code_bytes):
                code     = ConfirmationCode(code_bytes)
                datagram = DatagramMigrationResponse(WORK, ALICE, same_address, confirmation_code=code)
                payload  = WORK.serialize() + ALICE.serialize() + ALICE.serialize() + code_bytes
                restored = DatagramMigrationResponse.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(), b'B' + payload)
                self.assertEqual(len(restored), 1)

                relay_copy, = restored
                self.assertEqual(relay_copy.pub_key_contact, ALICE)
                self.assertEqual(relay_copy.profile_pub_key, WORK)
                self.assertEqual(relay_copy.existing_address, ALICE)
                self.assertEqual(relay_copy.new_address, ALICE)
                self.assertEqual(relay_copy.confirmation_code, code)
                self.assertIs(relay_copy.ts, TIMESTAMP)
                self.assertEqual(relay_copy.to_txp_rep_bytes(), datagram.to_txp_rep_bytes())
                for item in (datagram, relay_copy):
                    with self.assertRaisesRegex(ValidationError, 'acknowledgement is local to Relay'):
                        item.to_server_b85()

    def test_unchanged_address_without_code_is_rejected_at_construction_and_both_parsers(self) -> None:
        """Require a local delivery code to accept an unchanged destination address."""
        same_address = OnionPublicKeyContact.from_onion_address(ALICE.onion_address)

        payload = WORK.serialize() + ALICE.serialize() + ALICE.serialize()

        with self.assertRaisesRegex(ValidationError, 'different destination address'):
            DatagramMigrationResponse(WORK, ALICE, same_address)
        with self.assertRaisesRegex(ValidationError, 'different destination address'):
            DatagramMigrationResponse.from_txp_rep_bytes(TIMESTAMP, payload)
        with self.assertRaisesRegex(ValidationError, 'different destination address'):
            DatagramMigrationResponse.from_server_b85(TIMESTAMP, base64.b85encode(payload))

    def test_constructor_rejects_wrong_identity_roles_recipient_metadata_and_code(self) -> None:
        """Reject untyped identities, unaddressed recipients and invalid local metadata."""
        invalid: tuple[tuple[object, object, object, object, object, object, str], ...] = (
            (ALICE, ALICE, BOB, None, None, None, 'profile_pub_key'),
            (WORK, WORK, BOB, None, None, None, 'existing_address'),
            (WORK, ALICE, WORK, None, None, None, 'new_address'),
            (None, ALICE, BOB, None, None, None, 'profile_pub_key'),
            (WORK, None, BOB, None, None, None, 'existing_address'),
            (WORK, ALICE, None, None, None, None, 'new_address'),
            (WORK, ALICE, BOB, WORK, None, None, 'recipient'),
            (WORK, ALICE, BOB, contact('Charlie'), None, None, 'not an addressed address'),
            (WORK, ALICE, BOB, None, 'today', None, 'timestamp'),
            (WORK, ALICE, BOB, None, None, b'\x01', 'confirmation_code'),
            (WORK, ALICE, BOB, None, None, ConfirmationCode(b''), 'exactly 1 bytes'),
            (WORK, ALICE, BOB, None, None, ConfirmationCode(b'\x01\x02'), 'exactly 1 bytes'),
        )
        for profile, old, new, recipient, timestamp, code, message in invalid:
            with self.subTest(profile=profile, old=old, new=new, recipient=recipient, code=code):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramMigrationResponse(cast(OnionPublicKeyProfile, profile),
                                              cast(OnionPublicKeyContact, old),
                                              cast(OnionPublicKeyContact, new),
                                              cast(O[OnionPublicKeyContact], recipient),
                                              cast(O[datetime], timestamp),
                                              cast(O[ConfirmationCode], code))

    def test_local_profile_cannot_be_either_remote_address_even_with_a_delivery_code(self) -> None:
        """Reject the responder's address regardless of contact typing or code presence."""
        for profile in (WORK, CYPHERPUNKS):
            own_address = OnionPublicKeyContact.from_onion_address(profile.onion_address)
            for old, new in ((own_address, ALICE), (ALICE, own_address)):
                payload = profile.serialize() + old.serialize() + new.serialize()
                for code in (None, ConfirmationCode(b'\x00')):
                    with self.subTest(profile=profile, old=old, new=new, code=code):
                        with self.assertRaisesRegex(ValidationError, 'must address a remote profile'):
                            DatagramMigrationResponse(profile, old, new, confirmation_code=code)
                        local_payload = payload + (b'' if code is None else code.raw_bytes)
                        with self.assertRaisesRegex(ValidationError, 'must address a remote profile'):
                            DatagramMigrationResponse.from_txp_rep_bytes(TIMESTAMP, local_payload)
                with self.assertRaisesRegex(ValidationError, 'must address a remote profile'):
                    DatagramMigrationResponse.from_server_b85(TIMESTAMP, base64.b85encode(payload))

    def test_unselected_local_and_server_responses_require_a_recipient_for_delivery(self) -> None:
        """Fail explicitly when a delivery target has not yet been selected."""
        payload = WORK.serialize() + ALICE.serialize() + BOB.serialize()
        local   = DatagramMigrationResponse(WORK, ALICE, BOB)
        server  = DatagramMigrationResponse.from_server_b85(TIMESTAMP, base64.b85encode(payload))

        for datagram in (local, server):
            with self.subTest(datagram=datagram):
                with patch('src.common.exceptions.graceful_exit'):
                    with self.assertRaisesRegex(CriticalError, 'recipient is missing'):
                        _ = datagram.pub_key_contact

    def test_server_output_omits_local_confirmation_code_and_delivery_selection(self) -> None:
        """Publish exactly three public addresses while keeping the delivery code local."""
        payload = (WORK.onion_address.encode('ascii') + ALICE.onion_address.encode('ascii')
                   + BOB.onion_address.encode('ascii'))
        for recipient, code in ((ALICE, None), (BOB, ConfirmationCode(b'\xff'))):
            with self.subTest(recipient=recipient, code=code):
                datagram = DatagramMigrationResponse(WORK, ALICE, BOB, recipient, confirmation_code=code)
                server   = datagram.to_server_b85()

                self.assertEqual(server, b'B' + base64.b85encode(payload))
                self.assertEqual(len(server), 211)
                self.assertEqual(base64.b85decode(server[1:]), payload)

    def test_server_parser_preserves_response_direction_without_local_code(self) -> None:
        """Restore the responding profile and both remote accounts with receipt metadata."""
        for profile, old, new in ((WORK, ALICE, BOB), (CYPHERPUNKS, BOB, ALICE)):
            with self.subTest(profile=profile, old=old, new=new):
                payload  = profile.serialize() + old.serialize() + new.serialize()
                restored = DatagramMigrationResponse.from_server_b85(TIMESTAMP, base64.b85encode(payload))

                self.assertIs(type(restored), DatagramMigrationResponse)
                self.assertIsInstance(restored.profile_pub_key, OnionPublicKeyProfile)
                self.assertIsInstance(restored.existing_address, OnionPublicKeyContact)
                self.assertIsInstance(restored.new_address, OnionPublicKeyContact)
                self.assertEqual(restored.profile_pub_key, profile)
                self.assertEqual(restored.existing_address, old)
                self.assertEqual(restored.new_address, new)
                self.assertIsNone(restored.confirmation_code)
                self.assertIs(restored.ts, TIMESTAMP)
                self.assertEqual(restored.to_server_b85(), b'B' + base64.b85encode(payload))

    def test_local_parser_requires_three_addresses_and_at_most_one_code_byte(self) -> None:
        """Reject truncated accounts, extra code bytes, raw keys and non-byte inputs."""
        payload = WORK.serialize() + ALICE.serialize() + BOB.serialize()
        invalid: tuple[object, ...] = (
            b'', payload[:112], payload[:-1], payload + b'\x01\x02', b'B' + payload,
            WORK.public_bytes_raw + ALICE.public_bytes_raw + BOB.public_bytes_raw,
            payload.decode('ascii'), bytearray(payload), None,
        )
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaises(ValidationError):
                    DatagramMigrationResponse.from_txp_rep_bytes(TIMESTAMP, cast(bytes, malformed))

    def test_server_parser_requires_exact_base85_length_and_bytes_type(self) -> None:
        """Reject truncated, extended, still-framed and non-byte server payloads."""
        encoded = base64.b85encode(WORK.serialize() + ALICE.serialize() + BOB.serialize())
        invalid: tuple[object, ...] = (b'', encoded[:-1], encoded + b'x', b'B' + encoded,
                                      encoded.decode('ascii'), bytearray(encoded), None)
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaises(ValidationError):
                    DatagramMigrationResponse.from_server_b85(TIMESTAMP, cast(bytes, malformed))

    def test_server_parser_translates_base85_errors_and_retains_the_cause(self) -> None:
        """Translate illegal Base85 characters and overflowing encoded groups."""
        for malformed in (b' ' * 210, b'~' * 210):
            with self.subTest(payload=malformed):
                with self.assertRaisesRegex(ValidationError, 'invalid Base85') as raised:
                    DatagramMigrationResponse.from_server_b85(TIMESTAMP, malformed)
                self.assertIsInstance(raised.exception.__cause__, ValueError)

    def test_both_parsers_translate_invalid_addresses_in_each_identity_field(self) -> None:
        """Preserve the original address validation errors from either transport."""
        profile = WORK.serialize()
        old     = ALICE.serialize()
        new     = BOB.serialize()

        invalid = ((b'\xff' * 56, UnicodeDecodeError),
                   (b'a' * 56, CheckInputError),
                   (b'!' * 56, ValidationError),
                   (ALICE.onion_address.upper().encode('ascii'), ValidationError))
        for address, cause in invalid:
            for field, payload in (('profile', address + old + new),
                                   ('old', profile + address + new),
                                   ('new', profile + old + address)):
                with self.subTest(field=field, address=address):
                    with self.assertRaisesRegex(ValidationError, 'invalid Onion Address') as local_error:
                        DatagramMigrationResponse.from_txp_rep_bytes(TIMESTAMP, payload)
                    self.assertIsInstance(local_error.exception.__cause__, cause)
                    with self.assertRaisesRegex(ValidationError, 'invalid Onion Address') as server_error:
                        DatagramMigrationResponse.from_server_b85(TIMESTAMP, base64.b85encode(payload))
                    self.assertIsInstance(server_error.exception.__cause__, cause)

    def test_both_parsers_reject_invalid_receive_timestamp_after_valid_payload(self) -> None:
        """Validate receipt metadata even when all public response fields are valid."""
        payload = WORK.serialize() + ALICE.serialize() + BOB.serialize()
        timestamp: object = 'today'
        with self.assertRaisesRegex(ValidationError, 'timestamp'):
            DatagramMigrationResponse.from_txp_rep_bytes(cast(datetime, timestamp), payload)
        with self.assertRaisesRegex(ValidationError, 'timestamp'):
            DatagramMigrationResponse.from_server_b85(cast(datetime, timestamp), base64.b85encode(payload))


if __name__ == '__main__':
    unittest.main()
