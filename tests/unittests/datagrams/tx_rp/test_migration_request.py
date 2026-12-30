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
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, SettingLimitsInt
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord
from tests.unittests.datagrams.helpers import ALICE, BOB, contact, CYPHERPUNKS, TIMESTAMP, WORK


class TestMigrationRequestRecord(unittest.TestCase):
    """Protect migration direction, ordered recipients and public record validation."""

    def test_public_address_wire_format_and_round_trip_preserve_roles_and_order(self) -> None:
        """Encode profile addresses followed by zero or more ordered contact addresses."""
        for old, new in ((WORK, CYPHERPUNKS), (CYPHERPUNKS, WORK)):
            for contacts in ((), (ALICE,), (BOB, ALICE)):
                with self.subTest(old=old, new=new, contacts=contacts):
                    payload = (old.onion_address.encode('ascii') + new.onion_address.encode('ascii')
                               + b''.join(item.onion_address.encode('ascii') for item in contacts))
                    record   = MigrationRequestRecord(old, new, contacts)
                    restored = MigrationRequestRecord.deserialize(payload)

                    self.assertEqual(record.serialize(), payload)
                    self.assertEqual(len(payload), 112 + 56 * len(contacts))
                    self.assertEqual(restored, record)
                    self.assertIs(type(restored), MigrationRequestRecord)
                    self.assertIsInstance(restored.existing_profile, OnionPublicKeyProfile)
                    self.assertIsInstance(restored.new_profile, OnionPublicKeyProfile)
                    self.assertIsInstance(restored.contacts_to_migrate, tuple)
                    for restored_contact in restored.contacts_to_migrate:
                        self.assertIsInstance(restored_contact, OnionPublicKeyContact)

    def test_constructor_rejects_wrong_profile_roles_and_recipient_collection_types(self) -> None:
        """Require profile identities and a tuple containing only contact identities."""
        invalid: tuple[tuple[object, object, object, str], ...] = (
            (ALICE, CYPHERPUNKS, (BOB,), 'existing_profile'),
            (WORK, ALICE, (BOB,), 'new_profile'),
            (None, CYPHERPUNKS, (), 'existing_profile'),
            (WORK, None, (), 'new_profile'),
            (WORK, CYPHERPUNKS, [ALICE], 'contacts_to_migrate'),
            (WORK, CYPHERPUNKS, None, 'contacts_to_migrate'),
            (WORK, CYPHERPUNKS, (WORK,), 'contact'),
            (WORK, CYPHERPUNKS, (ALICE, None), 'contact'),
        )
        for old, new, contacts, message in invalid:
            with self.subTest(old=old, new=new, contacts=contacts):
                with self.assertRaisesRegex(ValidationError, message):
                    MigrationRequestRecord(cast(OnionPublicKeyProfile, old),
                                           cast(OnionPublicKeyProfile, new),
                                           cast(tuple[OnionPublicKeyContact, ...], contacts))

    def test_constructor_and_parser_reject_identical_profile_addresses(self) -> None:
        """Require migration to change the profile address, not just its object instance."""
        same_profile = OnionPublicKeyProfile.from_onion_address(WORK.onion_address)
        self.assertIsNot(same_profile, WORK)
        with self.assertRaisesRegex(ValidationError, 'different destination profile'):
            MigrationRequestRecord(WORK, same_profile, (ALICE,))
        with self.assertRaisesRegex(ValidationError, 'different destination profile'):
            MigrationRequestRecord.deserialize(WORK.serialize() + WORK.serialize() + ALICE.serialize())

    def test_constructor_and_parser_reject_duplicate_contact_addresses(self) -> None:
        """Reject repeated recipients even when they are separate contact objects."""
        same_contact = OnionPublicKeyContact.from_onion_address(ALICE.onion_address)
        self.assertIsNot(same_contact, ALICE)
        with self.assertRaisesRegex(ValidationError, 'duplicate contacts'):
            MigrationRequestRecord(WORK, CYPHERPUNKS, (ALICE, BOB, same_contact))
        with self.assertRaisesRegex(ValidationError, 'duplicate contacts'):
            MigrationRequestRecord.deserialize(
                WORK.serialize() + CYPHERPUNKS.serialize() + ALICE.serialize() + BOB.serialize() + ALICE.serialize())

    def test_exact_recipient_bound_round_trips_and_one_extra_contact_is_rejected(self) -> None:
        """Accept the maximum unique recipient list and reject counts above it."""
        limit    = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX
        contacts = tuple(contact(f'Migration recipient {index}') for index in range(limit))
        record   = MigrationRequestRecord(WORK, CYPHERPUNKS, contacts)
        payload  = record.serialize()

        self.assertEqual(len(payload), (2 + limit) * 56)
        self.assertEqual(MigrationRequestRecord.deserialize(payload), record)
        with self.assertRaisesRegex(ValidationError, 'recipient count exceeded'):
            MigrationRequestRecord(WORK, CYPHERPUNKS, contacts + (ALICE,))
        with self.assertRaises(ValidationError):
            MigrationRequestRecord.deserialize(payload + ALICE.serialize())

    def test_parser_requires_two_profiles_and_whole_address_fields_in_bytes(self) -> None:
        """Reject incomplete fields, raw profile keys and non-byte representations."""
        payload = WORK.serialize() + CYPHERPUNKS.serialize() + ALICE.serialize()
        invalid: tuple[object, ...] = (
            b'', payload[:56], payload[:111], payload[:-1], payload + b'x',
            WORK.public_bytes_raw + CYPHERPUNKS.public_bytes_raw,
            payload.decode('ascii'), bytearray(payload), None,
        )
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaises(ValidationError):
                    MigrationRequestRecord.deserialize(cast(bytes, malformed))

    def test_parser_translates_invalid_addresses_in_both_profiles_and_contacts(self) -> None:
        """Preserve the original errors for invalid encoding, checksums, and address spelling."""
        old = WORK.serialize()
        new = CYPHERPUNKS.serialize()

        invalid = ((b'\xff' * 56, UnicodeDecodeError),
                   (b'a' * 56, CheckInputError),
                   (b'!' * 56, ValidationError),
                   (ALICE.onion_address.upper().encode('ascii'), ValidationError))
        for address, cause in invalid:
            for field, payload in (('old', address + new + ALICE.serialize()),
                                   ('new', old + address + ALICE.serialize()),
                                   ('contact', old + new + BOB.serialize() + address)):
                with self.subTest(field=field, address=address):
                    with self.assertRaisesRegex(ValidationError, 'invalid Onion Address') as raised:
                        MigrationRequestRecord.deserialize(payload)
                    self.assertIsInstance(raised.exception.__cause__, cause)


class TestDatagramMigrationRequest(unittest.TestCase):
    """Protect local fan-out, confirmation metadata and the restricted server payload."""

    def test_local_wire_format_and_fan_out_preserve_recipients_and_optional_code(self) -> None:
        """Create one ordered Relay copy per contact, preserving the local code byte."""
        record = MigrationRequestRecord(WORK, CYPHERPUNKS, (BOB, ALICE))
        public_payload = (WORK.onion_address.encode('ascii') + CYPHERPUNKS.onion_address.encode('ascii')
                          + BOB.onion_address.encode('ascii') + ALICE.onion_address.encode('ascii'))
        for code_bytes in (None, b'\x00\x00', b'\x00\x7f', b'\x0f\xff'):
            with self.subTest(code=code_bytes):
                code     = None if code_bytes is None else ConfirmationCodeMigration(code_bytes)
                if code is not None:
                    record = MigrationRequestRecord(WORK, CYPHERPUNKS, (BOB,))
                    public_payload = record.serialize()
                payload  = public_payload + (b'' if code_bytes is None else code_bytes)
                datagram = DatagramMigrationRequest(record, confirmation_code=code)
                restored = DatagramMigrationRequest.from_txp_rep_bytes(TIMESTAMP, payload)

                self.assertEqual(datagram.to_txp_rep_bytes(), b'A' + payload)
                self.assertEqual(datagram.to_txp_rep_bytes(), bytes(DatagramHeader.MIGRATION_REQUEST) + payload)
                self.assertIs(datagram.migration_request, record)
                self.assertIs(datagram.confirmation_code, code)
                self.assertIs(datagram.profile_pub_key, WORK)
                self.assertEqual(datagram.DATAGRAM_TYPE_HR, DatagramTypeHR.MIGRATION_REQUEST)
                self.assertTrue(datagram.is_from_user)
                self.assertEqual(tuple(item.pub_key_contact for item in restored), record.contacts_to_migrate)
                for item in restored:
                    self.assertIs(type(item), DatagramMigrationRequest)
                    self.assertEqual(item.migration_request, record)
                    self.assertEqual(item.profile_pub_key, WORK)
                    self.assertEqual(item.confirmation_code, code)
                    self.assertIs(item.ts, TIMESTAMP)
                    self.assertEqual(item.to_txp_rep_bytes(), datagram.to_txp_rep_bytes())

    def test_selected_recipient_and_receive_timestamp_do_not_change_local_output(self) -> None:
        """Keep delivery selection and receipt metadata outside the multicast wire record."""
        record   = MigrationRequestRecord(WORK, CYPHERPUNKS, (ALICE,))
        datagram = DatagramMigrationRequest(record, ALICE, TIMESTAMP)

        self.assertIs(datagram.pub_key_contact, ALICE)
        self.assertIs(datagram.ts, TIMESTAMP)
        self.assertEqual(datagram.to_txp_rep_bytes(), DatagramMigrationRequest(record).to_txp_rep_bytes())

    def test_constructor_rejects_invalid_record_recipient_timestamp_and_code(self) -> None:
        """Reject wrong identity roles, non-member delivery targets and malformed codes."""
        record = MigrationRequestRecord(WORK, CYPHERPUNKS, (ALICE,))
        invalid: tuple[tuple[object, object, object, object, str], ...] = (
            (None, None, None, None, 'migration_request'),
            (record.serialize(), None, None, None, 'migration_request'),
            (record, WORK, None, None, 'recipient'),
            (record, BOB, None, None, 'absent from the contact list'),
            (record, ALICE, 'today', None, 'timestamp'),
            (record, None, None, b'\x01', 'confirmation_code'),
            (record, None, None, ConfirmationCode(b''), 'confirmation_code'),
            (record, None, None, ConfirmationCode(b'\x01\x02'), 'confirmation_code'),
        )
        for request, recipient, timestamp, code, message in invalid:
            with self.subTest(recipient=recipient, timestamp=timestamp, code=code):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramMigrationRequest(cast(MigrationRequestRecord, request),
                                             cast(O[OnionPublicKeyContact], recipient),
                                             cast(O[datetime], timestamp),
                                             confirmation_code=cast(O[ConfirmationCodeMigration], code))

    def test_local_output_and_parser_require_at_least_one_recipient(self) -> None:
        """Permit server-only records while rejecting empty local migration requests."""
        record = MigrationRequestRecord(WORK, CYPHERPUNKS, ())
        for code in (None, ConfirmationCodeMigration.from_hex('001')):
            with self.subTest(code=code):
                payload = record.serialize() + (b'' if code is None else code.raw_bytes)

                with self.assertRaisesRegex(ValidationError, 'had no contacts|exactly one contact'):
                    DatagramMigrationRequest(record, confirmation_code=code).to_txp_rep_bytes()
                with self.assertRaisesRegex(ValidationError, 'had no contacts'):
                    DatagramMigrationRequest.from_txp_rep_bytes(TIMESTAMP, payload)

    def test_unselected_multicast_and_server_copy_require_a_recipient_for_delivery(self) -> None:
        """Fail explicitly when delivery code asks for a recipient before one is selected."""
        record = MigrationRequestRecord(WORK, CYPHERPUNKS, (ALICE,))
        server = base64.b85encode(WORK.serialize() + CYPHERPUNKS.serialize())
        for datagram in (DatagramMigrationRequest(record), DatagramMigrationRequest.from_server_b85(TIMESTAMP, server)):
            with self.subTest(contacts=datagram.migration_request.contacts_to_migrate):
                with patch('src.common.exceptions.graceful_exit'):
                    with self.assertRaisesRegex(CriticalError, 'recipient is missing'):
                        _ = datagram.pub_key_contact

    def test_server_output_keeps_recipient_list_and_local_confirmation_code_private(self) -> None:
        """Expose only the source and destination profiles to the contact server."""
        payload = WORK.onion_address.encode('ascii') + CYPHERPUNKS.onion_address.encode('ascii')
        for recipients, code in (((BOB, ALICE), None), ((ALICE,), ConfirmationCodeMigration.from_hex('fff'))):
            with self.subTest(recipients=recipients, code=code):
                record   = MigrationRequestRecord(WORK, CYPHERPUNKS, recipients)
                datagram = DatagramMigrationRequest(record, recipients[0], confirmation_code=code)
                server   = datagram.to_server_b85()

                self.assertEqual(server, b'A' + base64.b85encode(payload))
                self.assertEqual(len(server), 141)
                self.assertEqual(base64.b85decode(server[1:]), payload)

    def test_server_parser_preserves_profile_direction_without_local_recipient_metadata(self) -> None:
        """Restore only the announced profile pair and the receipt timestamp."""
        for old, new in ((WORK, CYPHERPUNKS), (CYPHERPUNKS, WORK)):
            with self.subTest(old=old, new=new):
                record   = MigrationRequestRecord(old, new, ())
                restored = DatagramMigrationRequest.from_server_b85(TIMESTAMP, base64.b85encode(record.serialize()))

                self.assertEqual(restored.migration_request, record)
                self.assertEqual(restored.profile_pub_key, old)
                self.assertIsNone(restored.confirmation_code)
                self.assertIs(restored.ts, TIMESTAMP)
                self.assertEqual(restored.to_server_b85(), b'A' + base64.b85encode(record.serialize()))

    def test_local_parser_rejects_bad_framing_and_malformed_records(self) -> None:
        """Reject partial accounts, extra code bytes, invalid addresses and duplicate contacts."""
        payload = WORK.serialize() + CYPHERPUNKS.serialize() + ALICE.serialize()
        invalid = (b'', payload[:-1], payload + b'\x10\x02', b'A' + payload,
                   WORK.serialize() + CYPHERPUNKS.serialize() + b'!' * 56,
                   payload + ALICE.serialize())
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaises(ValidationError):
                    DatagramMigrationRequest.from_txp_rep_bytes(TIMESTAMP, malformed)

    def test_server_parser_requires_exact_base85_length_and_bytes_type(self) -> None:
        """Reject incomplete, extended, still-framed and non-byte server data."""
        encoded = base64.b85encode(WORK.serialize() + CYPHERPUNKS.serialize())
        invalid: tuple[object, ...] = (b'', encoded[:-1], encoded + b'x', b'A' + encoded,
                                      encoded.decode('ascii'), bytearray(encoded), None)
        for malformed in invalid:
            with self.subTest(payload=malformed):
                with self.assertRaises(ValidationError):
                    DatagramMigrationRequest.from_server_b85(TIMESTAMP, cast(bytes, malformed))

    def test_server_parser_translates_base85_errors_and_retains_the_cause(self) -> None:
        """Translate illegal Base85 characters and overflowing encoded groups."""
        for malformed in (b' ' * 140, b'~' * 140):
            with self.subTest(payload=malformed):
                with self.assertRaisesRegex(ValidationError, 'invalid Base85') as raised:
                    DatagramMigrationRequest.from_server_b85(TIMESTAMP, malformed)
                self.assertIsInstance(raised.exception.__cause__, ValueError)

    def test_server_parser_validates_decoded_profile_addresses(self) -> None:
        """Reject valid Base85 that carries invalid or unchanged profile accounts."""
        for payload, message in ((b'a' * 56 + CYPHERPUNKS.serialize(), 'invalid Onion Address'),
                                 (WORK.serialize() + b'\xff' * 56, 'invalid Onion Address'),
                                 (WORK.serialize() + WORK.serialize(), 'different destination profile')):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramMigrationRequest.from_server_b85(TIMESTAMP, base64.b85encode(payload))

    def test_local_and_server_parsers_validate_receive_timestamps(self) -> None:
        """Reject malformed receipt metadata after parsing otherwise valid public data."""
        payload = WORK.serialize() + CYPHERPUNKS.serialize() + ALICE.serialize()
        timestamp: object = 'today'
        with self.assertRaisesRegex(ValidationError, 'timestamp'):
            DatagramMigrationRequest.from_txp_rep_bytes(cast(datetime, timestamp), payload)
        with self.assertRaisesRegex(ValidationError, 'timestamp'):
            DatagramMigrationRequest.from_server_b85(cast(datetime, timestamp), base64.b85encode(payload[:112]))


if __name__ == '__main__':
    unittest.main()
