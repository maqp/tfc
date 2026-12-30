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

from datetime import datetime, UTC
from typing import Any

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.profile import ProfileScheduleRow
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, FieldLength, KeyLength, RelayCommand
from src.common.types_custom import BoolAllowContactRequests
from src.common.utils.encoding import int_to_bytes, str_to_padded_bytes
from src.datagrams.tx_rp.command.setup_profiles import (
    DatagramRelaySetupProfiles,
    MAX_RELAY_SETUP_CONTACTS_PER_PROFILE,
    MAX_RELAY_SETUP_PROFILES,
    RELAY_PROFILE_RECORD_FIXED_LENGTH,
    RelayProfileSetupRecord,
)
from tests.unittests.datagrams.helpers import ALICE, BOB, contact, TIMESTAMP, unchecked


BUFFER_KEY = BufferKey(b'B' * KeyLength.SYMMETRIC_KEY)


ACTIVE_SCHEDULE = ((ProfileScheduleRow(True, 9 * 60, 17 * 60),)
                   + tuple(ProfileScheduleRow() for _ in range(6)))


def setup_record(index: int = 1,
                 *,
                 onion_private_key     : Any = None,
                 buffer_key            : Any = None,
                 confirmation_code     : Any = None,
                 desired_online        : Any = True,
                 pending_contacts      : Any = (),
                 existing_contacts     : Any = (),
                 generation            : Any = 7,
                 bring_online_on_login : Any = False,
                 timezone_name         : Any = 'UTC',
                 schedule              : Any = ACTIVE_SCHEDULE,
                 ) -> RelayProfileSetupRecord:
    """Create a deterministic record while permitting explicit invalid boundary values."""
    onion_private_key = onion_private_key or OnionServicePrivateKey(bytes([0x40 + index]) * 32)
    buffer_key        = buffer_key        or BUFFER_KEY
    confirmation_code = confirmation_code or ConfirmationCode(bytes([index]))
    return RelayProfileSetupRecord(onion_private_key     = onion_private_key,
                                   buffer_key            = buffer_key,
                                   confirmation_code     = confirmation_code,
                                   desired_online        = desired_online,
                                   pending_contacts      = pending_contacts,
                                   existing_contacts     = existing_contacts,
                                   generation            = generation,
                                   bring_online_on_login = bring_online_on_login,
                                   timezone_name         = timezone_name,
                                   schedule              = schedule)


def setup_payload(datagram: DatagramRelaySetupProfiles) -> bytes:
    """Strip the outer datagram and Relay command headers from a snapshot."""
    prefix = DatagramHeader.RELAY_COMMAND + RelayCommand.ONION_SERVICE_SETUP_PROFILES
    return datagram.to_txp_rep_bytes()[len(prefix):]


def encrypted_setup_payload(record: RelayProfileSetupRecord, plaintext: bytes) -> bytes:
    """Wrap modified profile fields in an authenticated one-profile snapshot."""
    header = b'\x01' + int_to_bytes(1)
    profile_id = record.profile_pub_key.public_bytes_raw
    associated_data = (DatagramHeader.RELAY_COMMAND + RelayCommand.ONION_SERVICE_SETUP_PROFILES
                       + header + int_to_bytes(0) + profile_id)
    ciphertext = record.buffer_key.encrypt_and_sign(plaintext, ad=associated_data)
    return header + profile_id + int_to_bytes(len(ciphertext)) + ciphertext


class TestRelayProfileSetupRecord(unittest.TestCase):
    """Test one profile record's layout, policy, identities, and validation."""

    def test_record_has_exact_fixed_and_variable_field_order(self) -> None:
        """Serialize credentials, policy, counts, pending contacts, then existing contacts."""
        private_key = OnionServicePrivateKey(b'K' * KeyLength.ONION_SERVICE_PRIVATE_KEY)
        buffer_key  = BufferKey(b'B' * KeyLength.SYMMETRIC_KEY)
        confirmation = ConfirmationCode(b'C')
        record = RelayProfileSetupRecord(onion_private_key     = private_key,
                                         buffer_key            = buffer_key,
                                         confirmation_code     = confirmation,
                                         desired_online        = True,
                                         pending_contacts      = (ALICE,),
                                         existing_contacts     = (BOB,),
                                         generation            = 0x0102030405060708,
                                         bring_online_on_login = False,
                                         timezone_name         = 'Europe/Helsinki',
                                         schedule              = ACTIVE_SCHEDULE)
        expected = (private_key.raw_private_bytes
                    + b'C'
                    + b'\x01'
                    + (0x0102030405060708).to_bytes(8)
                    + b'\x00'
                    + str_to_padded_bytes('Europe/Helsinki')
                    + b''.join(row.serialize() for row in ACTIVE_SCHEDULE)
                    + int_to_bytes(1)
                    + int_to_bytes(1)
                    + int_to_bytes(0)
                    + ALICE.serialize()
                    + BOB.serialize())

        associated_data = b'relay-profile-test'
        serialized      = record.serialize(associated_data)
        profile_id      = record.profile_pub_key.public_bytes_raw
        self.assertEqual(serialized[:len(profile_id)], profile_id)
        ciphertext = serialized[len(profile_id) + FieldLength.ENCODED_INTEGER:]
        self.assertEqual(buffer_key.auth_and_decrypt(ciphertext, ad=associated_data + profile_id), expected)
        self.assertNotIn(buffer_key.raw_bytes, serialized)
        self.assertEqual(record.onion_address, private_key.onion_addr)
        self.assertEqual(record.profile_pub_key.public_bytes_raw, private_key.onion_pub_key.public_bytes_raw)

    def test_schedule_evaluation_uses_record_timezone_and_rows(self) -> None:
        """Report a Monday UTC interval as online inside and offline outside it."""
        record = setup_record()

        self.assertTrue(record.scheduled_online_at(datetime( 2024, 1, 1, 10, tzinfo=UTC)))
        self.assertFalse(record.scheduled_online_at(datetime(2024, 1, 1, 18, tzinfo=UTC)))

    def test_credentials_reject_wrong_roles_uninitialized_and_bad_confirmation(self) -> None:
        """Require the three credential wrappers and an initialized one-byte confirmation."""
        cases = (
            ({'onion_private_key' : unchecked(object())},     'invalid Onion Service key'),
            ({'buffer_key'        : unchecked(object())},     'invalid BufferKey'),
            ({'confirmation_code' : unchecked(object())},     'invalid confirmation code'),
            ({'confirmation_code' : ConfirmationCode(None)},  'was not initialized'),
            ({'confirmation_code' : ConfirmationCode(b'xx')}, 'relay_profile_confirmation_code'),
        )

        for overrides, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    setup_record(**overrides)

    def test_policy_rejects_invalid_booleans_generation_timezone_and_schedule(self) -> None:
        """Validate every policy field and the full seven-row tuple."""
        cases = (
            ({'desired_online'        : unchecked(1)},                                  'online state must be boolean'),
            ({'generation'            : -1},                                            'non-negative integer'),
            ({'generation'            : unchecked(True)},                               'non-negative integer'),
            ({'generation'            : unchecked('1')},                                'non-negative integer'),
            ({'generation'            : 1 << 64},                                       'exceeded'),
            ({'bring_online_on_login' : unchecked(1)},                                  'login-online setting must be boolean'),
            ({'timezone_name'         : 'Mars/Phobos'},                                 'Unknown profile timezone'),
            ({'schedule'              : unchecked(list(ACTIVE_SCHEDULE))},              'seven weekday rows'),
            ({'schedule'              : ACTIVE_SCHEDULE[:-1]},                          'seven weekday rows'),
            ({'schedule'              : unchecked(ACTIVE_SCHEDULE[:-1] + (object(),))}, 'seven weekday rows'),
        )

        for overrides, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    setup_record(**overrides)

        self.assertEqual(setup_record(generation=(1 << 64) - 1).generation, (1 << 64) - 1)

    def test_contacts_reject_wrong_collections_roles_duplicates_and_bound(self) -> None:
        """Require two tuples of unique contact-role keys within the combined bound."""
        cases = (
            ({'pending_contacts'  : unchecked([ALICE])},                                    'collections must be tuples'),
            ({'existing_contacts' : unchecked([BOB])},                                      'collections must be tuples'),
            ({'pending_contacts'  : unchecked((object(),))},                                'invalid contact key'),
            ({'pending_contacts'  : (ALICE,),                                               'existing_contacts': (ALICE,)}, 'duplicate contact'),
            ({'pending_contacts'  : (ALICE,) * (MAX_RELAY_SETUP_CONTACTS_PER_PROFILE + 1)}, 'count exceeds'),
        )

        for overrides, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    setup_record(**overrides)


class TestDatagramRelaySetupProfiles(unittest.TestCase):
    """Test complete profile snapshots and hostile wire inputs."""

    def test_zero_profile_snapshot_has_exact_header_and_fields(self) -> None:
        """Represent an empty authoritative snapshot with its flag and zero count."""
        datagram = DatagramRelaySetupProfiles(profiles=(), allow_contact_requests=BoolAllowContactRequests(False))
        payload  = b'\x00' + int_to_bytes(0)
        restored = DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, payload, BUFFER_KEY)

        self.assertEqual(datagram.to_txp_rep_bytes(),
                         DatagramHeader.RELAY_COMMAND + RelayCommand.ONION_SERVICE_SETUP_PROFILES + payload)
        self.assertEqual(restored.profiles, ())
        self.assertFalse(restored.allow_contact_requests)
        self.assertIs(restored.timestamp, TIMESTAMP)
        self.assertIs(restored.ts, TIMESTAMP)

    def test_one_profile_snapshot_matches_independently_assembled_record(self) -> None:
        """Frame one exact profile record after flag and count fields."""
        record   = setup_record(pending_contacts=(ALICE,), existing_contacts=(BOB,))
        datagram = DatagramRelaySetupProfiles(profiles=(record,),
                                               allow_contact_requests=BoolAllowContactRequests(True))
        header = b'\x01' + int_to_bytes(1)
        associated_data = DatagramHeader.RELAY_COMMAND + RelayCommand.ONION_SERVICE_SETUP_PROFILES + header + int_to_bytes(0)
        payload = header + record.serialize(associated_data)
        restored = DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, payload, record.buffer_key)

        serialized = setup_payload(datagram)
        self.assertEqual(serialized[:len(header)], header)
        independently_parsed = DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, serialized, record.buffer_key).profiles[0]
        self.assertEqual(independently_parsed._serialize_plaintext(), restored.profiles[0]._serialize_plaintext())
        parsed = restored.profiles[0]
        self.assertEqual(parsed.onion_private_key.raw_private_bytes, record.onion_private_key.raw_private_bytes)
        self.assertEqual(parsed.buffer_key.raw_bytes, record.buffer_key.raw_bytes)
        self.assertEqual(parsed.confirmation_code, record.confirmation_code)
        self.assertEqual(parsed.profile_pub_key, record.profile_pub_key)
        self.assertIs(parsed.desired_online, record.desired_online)
        self.assertEqual(parsed.generation, record.generation)
        self.assertIs(parsed.bring_online_on_login, record.bring_online_on_login)
        self.assertEqual(parsed.timezone_name, record.timezone_name)
        self.assertEqual(parsed.schedule, record.schedule)
        self.assertEqual(parsed.pending_contacts, (ALICE,))
        self.assertEqual(parsed.existing_contacts, (BOB,))

    def test_multiple_variable_records_preserve_order_and_contact_partitions(self) -> None:
        """Advance offsets across pending-only, existing-only, and mixed records."""
        charlie = contact('Charlie')
        records = (setup_record(pending_contacts=(ALICE,)),
                   setup_record(2, existing_contacts=(BOB, charlie), desired_online=False,
                                generation=19, bring_online_on_login=True),
                   setup_record(3, pending_contacts=(BOB,), existing_contacts=(ALICE,)))
        datagram = DatagramRelaySetupProfiles(profiles=records,
                                               allow_contact_requests=BoolAllowContactRequests(False))

        restored = DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, setup_payload(datagram), BUFFER_KEY)

        self.assertEqual(tuple(record.profile_pub_key for record in restored.profiles),
                         tuple(record.profile_pub_key for record in records))
        self.assertEqual(restored.profiles[0].pending_contacts, (ALICE,))
        self.assertEqual(restored.profiles[0].existing_contacts, ())
        self.assertEqual(restored.profiles[1].pending_contacts, ())
        self.assertEqual(restored.profiles[1].existing_contacts, (BOB, charlie))
        self.assertEqual(restored.profiles[2].pending_contacts, (BOB,))
        self.assertEqual(restored.profiles[2].existing_contacts, (ALICE,))

    def test_constructor_rejects_invalid_snapshot_fields_and_duplicates(self) -> None:
        """Validate tuple shape, record roles, top-level fields, counts, and profile uniqueness."""
        record = setup_record()
        cases = (
            (unchecked([record]),                        True,         None,         'must be a tuple'),
            ((unchecked(object()),),                     True,         None,         'invalid profile record'),
            ((record,),                                  unchecked(1), None,         'must be boolean'),
            ((record,),                                  True,         unchecked(0), 'invalid timestamp'),
            ((record, record),                           True,         None,         'duplicate local profile'),
            ((record,) * (MAX_RELAY_SETUP_PROFILES + 1), True,         None,         'profile count exceeds'),
        )

        for profiles, allow, timestamp, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelaySetupProfiles(profiles=profiles,
                                                allow_contact_requests=allow,
                                                timestamp=timestamp)

    def test_parser_rejects_header_boolean_count_and_trailing_data(self) -> None:
        """Validate snapshot framing before reading any profile record."""
        cases = (
            (b'',                                                      'relay_profile_setup'),
            (b'\x01',                                                  'relay_profile_setup'),
            (b'\xff' + int_to_bytes(0),                                'must be a boolean byte of 0x00 or 0x01'),
            (b'\x02' + int_to_bytes(0),                                'must be a boolean byte of 0x00 or 0x01'),
            (b'\x01' + int_to_bytes(MAX_RELAY_SETUP_PROFILES + 1),      'profile count exceeds'),
            (b'\x01' + int_to_bytes(0) + b'x',                          'trailing bytes'),
            (b'\x01' + int_to_bytes(1),                                'encrypted_profile_header'),
        )

        for payload, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, payload, BUFFER_KEY)

    def test_parser_rejects_truncated_invalid_and_excessive_contacts(self) -> None:
        """Validate declared contact partitions before constructing profile records."""
        record  = setup_record(pending_contacts=(ALICE,))
        payload = bytearray(record._serialize_plaintext())
        pending_count_offset  = RELAY_PROFILE_RECORD_FIXED_LENGTH - 3 * FieldLength.ENCODED_INTEGER
        existing_count_offset = pending_count_offset + FieldLength.ENCODED_INTEGER
        contact_offset        = RELAY_PROFILE_RECORD_FIXED_LENGTH

        with self.assertRaisesRegex(ValidationError, 'contact data was truncated'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(payload[:-1])), BUFFER_KEY)

        invalid_address = payload.copy()
        invalid_address[contact_offset:contact_offset + FieldLength.ONION_ADDRESS] = b'a' * FieldLength.ONION_ADDRESS
        with self.assertRaisesRegex(ValidationError, 'invalid contact address'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(invalid_address)), BUFFER_KEY)

        oversized = payload.copy()
        oversized[pending_count_offset:pending_count_offset + 8] = int_to_bytes(
            MAX_RELAY_SETUP_CONTACTS_PER_PROFILE + 1)
        with self.assertRaisesRegex(ValidationError, 'contact count exceeds'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(oversized)), BUFFER_KEY)

        combined = payload.copy()
        combined[pending_count_offset:pending_count_offset + 8] = int_to_bytes(6_000)
        combined[existing_count_offset:existing_count_offset + 8] = int_to_bytes(6_000)
        with self.assertRaisesRegex(ValidationError, 'contact count exceeds'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(combined)), BUFFER_KEY)

    def test_parser_rejects_invalid_credentials_booleans_timezone_and_schedule(self) -> None:
        """Reject invalid record fields and malformed profile policy."""
        record = setup_record()
        payload = bytearray(record._serialize_plaintext())
        desired_offset  = KeyLength.ONION_SERVICE_PRIVATE_KEY + FieldLength.CONFIRM_CODE
        login_offset    = desired_offset  + FieldLength.ENCODED_BOOLEAN + FieldLength.ENCODED_INTEGER
        timezone_offset = login_offset    + FieldLength.ENCODED_BOOLEAN
        schedule_offset = timezone_offset + FieldLength.PADDED_UTF32_STR

        zero_key = payload.copy()
        zero_key[:KeyLength.ONION_SERVICE_PRIVATE_KEY] = bytes(KeyLength.ONION_SERVICE_PRIVATE_KEY)
        with self.assertRaisesRegex(ValidationError, 'relay_profile_onion_private_key'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(zero_key)), BUFFER_KEY)

        for offset, label in ((desired_offset, 'online state'), (login_offset, 'login-online setting')):
            with self.subTest(label=label):
                malformed = payload.copy()
                malformed[offset] = 2
                with self.assertRaisesRegex(ValidationError, label):
                    DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(malformed)), BUFFER_KEY)

        bad_utf = payload.copy()
        bad_utf[timezone_offset:timezone_offset + FieldLength.PADDED_UTF32_STR] = b'\xff' * FieldLength.PADDED_UTF32_STR
        with self.assertRaisesRegex(ValidationError, 'policy was malformed'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(bad_utf)), BUFFER_KEY)

        bad_timezone = payload.copy()
        bad_timezone[timezone_offset:timezone_offset + FieldLength.PADDED_UTF32_STR] = str_to_padded_bytes('Mars/Phobos')
        with self.assertRaisesRegex(ValidationError, 'Unknown profile timezone'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(bad_timezone)), BUFFER_KEY)

        bad_minute = payload.copy()
        bad_minute[schedule_offset + 1:schedule_offset + 3] = (24 * 60).to_bytes(2)
        with self.assertRaisesRegex(ValidationError, 'outside one day'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(bad_minute)), BUFFER_KEY)

        altered_payload = payload.copy()
        altered_payload[schedule_offset] = 2
        with self.assertRaisesRegex(ValidationError, 'unexpected record format'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, encrypted_setup_payload(record, bytes(altered_payload)), BUFFER_KEY)


    def test_encrypted_snapshot_rejects_missing_key_tampering_and_bad_framing(self) -> None:
        """Reject unauthenticated snapshots and invalid encrypted record lengths."""
        record = setup_record()
        datagram = DatagramRelaySetupProfiles(profiles=(record,),
                                               allow_contact_requests=BoolAllowContactRequests(True))
        payload = setup_payload(datagram)
        DatagramRelaySetupProfiles.validate_cached_payload(payload)
        with self.assertRaisesRegex(ValidationError, 'Buffer key has not arrived'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, payload)

        tampered = payload[:-1] + bytes([payload[-1] ^ 1])
        with self.assertRaisesRegex(ValidationError, 'authentication failed'):
            DatagramRelaySetupProfiles.from_txp_rep_bytes(TIMESTAMP, tampered, BUFFER_KEY)
        with self.assertRaisesRegex(ValidationError, 'Invalid encrypted Relay profile record'):
            DatagramRelaySetupProfiles.validate_cached_payload(payload[:-1])
        with self.assertRaisesRegex(ValidationError, 'record was truncated'):
            RelayProfileSetupRecord.from_encrypted_bytes(
                BUFFER_KEY, record.profile_pub_key, BUFFER_KEY.encrypt_and_sign(b'x', ad=b'test'), b'test')
