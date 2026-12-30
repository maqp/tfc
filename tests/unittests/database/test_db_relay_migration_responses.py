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

import json
import unittest

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from unittest.mock import call, patch

from src.backend.relay.entities import RelayMigrationResponse
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID, RelayLimits
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase, TFCDatabase
from src.database.db_relay_migration_responses import RelayMigrationInbox, RelayMigrationResponses
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class TestRelayMigrationInbox(unittest.TestCase):
    """Test durable delivery and validation of downloaded migration replies."""

    def setUp(self) -> None:
        """Create a profile inbox backed by an isolated encrypted database."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        working_dir = patch('src.database.database.get_working_dir', return_value=directory.name)
        working_dir.start()
        self.addCleanup(working_dir.stop)

        self.buffer_key = BufferKey(b'\x72' * 32)
        self.profile    = nick_to_profile_pub_key('Work')
        self.inbox      = RelayMigrationInbox(self.buffer_key, ProgramID.RP, self.profile)

        database_name = profile_buffer_database_name(DBName.RELAY_MIGRATION_INBOX, self.profile)
        self.database = TFCBufferKeyDatabase(database_name, self.buffer_key, ProgramID.RP)
        self.response = RelayMigrationResponse(datetime(2026, 10, 8, 12, 34, 56, tzinfo=timezone.utc),
                                               nick_to_contact_pub_key('Alice').onion_address,
                                               nick_to_profile_pub_key('Home').onion_address,
                                               self.profile.onion_address,
                                               source_address=self.profile.onion_address)

    def test_inbox_recovers_pending_write_and_retires_response_after_delivery(self) -> None:
        """Reopen a staged response after interruption and persist its later removal."""
        self.assertEqual(self.inbox.responses(), [])
        self.assertEqual(self.inbox.store(self.response), self.response)

        active_path = Path(self.database.path_to_db)
        staged_path = Path(self.database.path_to_temp_db)
        active_path.replace(staged_path)

        reopened = RelayMigrationInbox(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(reopened.responses(), [self.response])
        self.assertTrue(active_path.is_file())
        self.assertFalse(staged_path.exists())

        reopened.discard(self.response)
        self.assertEqual(self.inbox.responses(), [])
        with patch.object(TFCDatabase, 'store_database') as write:
            reopened.discard(self.response)
        write.assert_not_called()

    def test_full_inbox_keeps_first_timestamp_and_rejects_new_responses(self) -> None:
        """Accept a retransmission at capacity while preserving the first receipt."""
        retry = replace(self.response, timestamp=self.response.timestamp + timedelta(seconds=1))
        other = replace(self.response, contact_address=nick_to_contact_pub_key('Bob').onion_address)
        with patch('src.database.db_relay_migration_responses.RelayLimits',
                   spec=RelayLimits, MIGRATION_RESPONSE_CACHE_SIZE=1):
            self.inbox.store(self.response)
            self.assertEqual(self.inbox.store(retry), self.response)
            with self.assertRaisesRegex(ValidationError, 'inbox is full'):
                self.inbox.store(other)
            self.assertEqual(self.inbox.responses(), [self.response])

    def test_inbox_rejects_responses_received_by_another_profile(self) -> None:
        """Keep responses in the inbox of the profile that fetched them."""
        other = replace(self.response, profile_address=self.response.new_address)
        with self.assertRaisesRegex(ValidationError, 'another inbox profile'):
            self.inbox.store(other)
        self.assertEqual(self.inbox.responses(), [])

    def test_inbox_rejects_invalid_saved_responses(self) -> None:
        """Reject invalid encodings, record shapes, routes, timestamps, and duplicate replies."""
        contact     = self.response.contact_address
        source      = self.response.source_address
        destination = self.response.new_address
        timestamp   = self.response.timestamp.isoformat()
        row         = [contact, source, destination, timestamp]

        unrelated = nick_to_profile_pub_key('Travel').onion_address
        spaced    = self.response.timestamp.isoformat(sep=' ')
        oversized = [None] * (RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE + 1)

        record_cases: tuple[tuple[object, str], ...] = (
            ({},                                              'invalid record list'),
            (oversized,                                       'invalid record list'),
            ([row, row],                                      'duplicate response'),
            ([None],                                          'invalid response'),
            ([row[:3]],                                       'invalid response'),
            ([[contact, source,    destination, 1]],          'invalid response'),
            ([[contact, source,    source,      timestamp]],  'another route'),
            ([[contact, unrelated, destination, timestamp]],  'another route'),
            ([[contact, source,    destination, 'invalid']],  'invalid timestamp'),
            ([[contact, source,    destination, spaced]],     'timestamp did not match the saved ISO format'),
        )
        cases = [(b'\xff', 'invalid JSON'), (b'{', 'invalid JSON')]
        cases.extend((json.dumps(records).encode(), message) for records, message in record_cases)
        for payload, message in cases:
            with self.subTest(message=message, payload_prefix=payload[:160]):
                self.database.store_database(payload)
                with self.assertRaisesRegex(ValidationError, message):
                    self.inbox.responses()
                self.assertEqual(self.database.load_database(), payload)


class TestRelayMigrationResponses(unittest.TestCase):
    """Protect profile-bound replies and confirmation codes across Relay restarts."""

    def setUp(self) -> None:
        """Create real encrypted response storage in an isolated temporary directory."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        working_dir = patch('src.database.database.get_working_dir', return_value=directory.name)
        working_dir.start()
        self.addCleanup(working_dir.stop)

        self.buffer_key        = BufferKey(b'\x72' * 32)
        self.profile           = nick_to_profile_pub_key('Work')
        self.destination       = nick_to_profile_pub_key('Home').onion_address
        self.other_destination = nick_to_profile_pub_key('Travel').onion_address
        self.alice             = nick_to_contact_pub_key('Alice').onion_address
        self.bob               = nick_to_contact_pub_key('Bob').onion_address
        self.carol             = nick_to_contact_pub_key('Carol').onion_address
        self.timestamp         = datetime(2026, 10, 8, 12, 34, 56, 123456, tzinfo=timezone.utc)
        self.code              = ConfirmationCodeMigration.from_hex('0af')
        self.response          = RelayMigrationResponse(self.timestamp, self.alice, self.destination,
                                                        self.profile.onion_address)

        database_name = profile_buffer_database_name(DBName.RELAY_MIGRATION_RESPONSES, self.profile)
        self.database = TFCBufferKeyDatabase(database_name, self.buffer_key, ProgramID.RP)
        self.responses = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)

    def load_plaintext(self, plaintext: bytes) -> RelayMigrationResponses:
        """Encrypt supplied cache contents and reopen through the public constructor."""
        self.database.store_database(plaintext)
        return RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Profile Storage and Restart Recovery                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_new_cache_encrypts_empty_responses_and_codes_and_reopens_without_writing(self) -> None:
        """Create both empty collections and preserve them when reopening the database."""
        plaintext = b'{"responses":[],"confirmation_codes":[]}'
        self.assertEqual(self.responses.get_list_of_migration_responses(), [])
        self.assertEqual(self.responses.get_confirmation_codes(), [])
        self.assertEqual(self.database.load_database(), plaintext)
        self.assertNotEqual(Path(self.database.path_to_db).read_bytes(), plaintext)
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [])
        self.assertEqual(restored.get_confirmation_codes(), [])

    def test_database_factory_receives_the_profile_name_key_and_program(self) -> None:
        """Bind encrypted response storage to the exact profile, key and program."""
        suffix         = self.profile.public_bytes_raw.hex()
        response_name  = f'{DBName.RELAY_MIGRATION_RESPONSES}_{suffix}'
        inbox_name     = f'{DBName.RELAY_MIGRATION_INBOX}_{suffix}'
        with patch('src.database.db_relay_migration_responses.TFCBufferKeyDatabase',
                   wraps=TFCBufferKeyDatabase) as factory:
            RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(factory.call_args_list, [call(response_name, self.buffer_key, ProgramID.RP),
                                                  call(inbox_name, self.buffer_key, ProgramID.RP)])

    def test_profiles_keep_separate_responses_and_codes_for_the_same_contact(self) -> None:
        """Do not transfer another local profile's reply, code or dismissal."""
        other_profile = nick_to_profile_pub_key('Personal')
        other = RelayMigrationResponses(self.buffer_key, ProgramID.RP, other_profile)
        other_code = ConfirmationCodeMigration.from_hex('0be')
        other_response = replace(self.response, profile_address=other_profile.onion_address,
                                 new_address=self.other_destination, confirmation_code=other_code)
        self.responses.add_migration_response(self.response)
        self.responses.add_confirmation_code(self.alice, self.destination, self.code)
        self.assertEqual(other.get_list_of_migration_responses(), [])
        self.assertEqual(other.get_confirmation_codes(), [])
        other.add_migration_response(other_response)
        other.add_confirmation_code(self.alice, self.other_destination, other_code)
        self.assertTrue(self.responses.remove_migration_response(self.alice))

        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, other_profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [other_response])
        self.assertEqual(restored.get_confirmation_codes(), [(self.alice, self.other_destination, other_code)])
        self.assertEqual(self.responses.get_list_of_migration_responses(), [])
        self.assertEqual(self.responses.get_confirmation_codes(), [(self.alice, self.destination, self.code)])
        self.assertTrue(self.responses.remove_migration_response(self.alice, completed=True))
        self.assertEqual(self.responses.get_confirmation_codes(), [])

    def test_local_code_survives_restart_before_and_after_the_response_arrives(self) -> None:
        """Keep a preannounced code independently of the later contact response."""
        self.responses.add_confirmation_code(self.alice, self.destination, self.code)
        waiting = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(waiting.get_list_of_migration_responses(), [])
        self.assertEqual(waiting.get_confirmation_codes(), [(self.alice, self.destination, self.code)])
        waiting.add_migration_response(self.response)

        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [self.response])
        self.assertIsNone(restored.get_list_of_migration_responses()[0].confirmation_code)
        self.assertEqual(restored.get_confirmation_codes(), [(self.alice, self.destination, self.code)])
        replies = restored.get_list_of_migration_responses()
        codes   = restored.get_confirmation_codes()
        replies.clear()
        codes.clear()
        self.assertEqual(restored.get_list_of_migration_responses(), [self.response])
        self.assertEqual(restored.get_confirmation_codes(), [(self.alice, self.destination, self.code)])

    def test_replacement_preserves_receipt_order_and_saved_responses_and_codes(self) -> None:
        """Move a replacement to the end without sorting by its older timestamp."""
        bob = replace(self.response, contact_address=self.bob,
                      timestamp=self.timestamp.replace(tzinfo=None))
        replacement = replace(self.response, new_address=self.other_destination,
                              timestamp=self.timestamp - timedelta(days=1), confirmation_code=self.code)
        self.responses.add_migration_response(self.response)
        self.responses.add_migration_response(bob)
        self.responses.add_migration_response(replacement)
        self.responses.add_confirmation_code(self.alice, self.other_destination, self.code)
        payload = {
            'responses': [
                {'timestamp': bob.timestamp.isoformat(), 'contact_address': self.bob,
                 'new_address': self.destination, 'confirmation_code': None},
                {'timestamp': replacement.timestamp.isoformat(), 'contact_address': self.alice,
                 'new_address': self.other_destination, 'confirmation_code': '0af'},
            ],
            'confirmation_codes': [
                {'contact_address': self.alice, 'new_address': self.other_destination, 'code': '0af'},
            ],
        }
        self.assertEqual(self.database.load_database(),
                         json.dumps(payload, allow_nan=False, separators=(',', ':')).encode())
        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [bob, replacement])
        self.assertEqual([r.timestamp.isoformat() for r in restored.get_list_of_migration_responses()],
                         [bob.timestamp.isoformat(), replacement.timestamp.isoformat()])
        self.assertEqual(restored.get_confirmation_codes(), [(self.alice, self.other_destination, self.code)])

    def test_response_eviction_retains_local_codes_and_recently_replaced_replies(self) -> None:
        """Bound reply retention without discarding the independent local code list."""
        bob   = replace(self.response, contact_address=self.bob)
        carol = replace(self.response, contact_address=self.carol)
        replacement = replace(self.response, new_address=self.other_destination)
        self.responses.add_confirmation_code(self.bob, self.destination, self.code)
        with patch('src.database.db_relay_migration_responses.RelayLimits',
                   spec=RelayLimits, MIGRATION_RESPONSE_CACHE_SIZE=2):
            self.responses.add_migration_response(self.response)
            self.responses.add_migration_response(bob)
            self.responses.add_migration_response(replacement)
            self.responses.add_migration_response(carol)
            restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [replacement, carol])
        self.assertEqual(self.responses.get_list_of_migration_responses(), [replacement, carol])
        self.assertEqual(restored.get_confirmation_codes(), [(self.bob, self.destination, self.code)])

    def test_code_eviction_keeps_changed_associations_and_does_not_evict_responses(self) -> None:
        """Move a changed destination's code to the end while keeping response state."""
        changed_code = ConfirmationCodeMigration.from_hex('0be')
        self.responses.add_migration_response(self.response)
        with patch('src.database.db_relay_migration_responses.RelayLimits',
                   spec=RelayLimits, MIGRATION_RESPONSE_CACHE_SIZE=2):
            self.responses.add_confirmation_code(self.alice, self.destination, self.code)
            self.responses.add_confirmation_code(self.bob, self.destination, self.code)
            self.responses.add_confirmation_code(self.alice, self.other_destination, changed_code)
            self.responses.add_confirmation_code(self.carol, self.destination, self.code)
            restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        expected = [(self.alice, self.other_destination, changed_code), (self.carol, self.destination, self.code)]
        self.assertEqual(self.responses.get_confirmation_codes(), expected)
        self.assertEqual(restored.get_confirmation_codes(), expected)
        self.assertEqual(restored.get_list_of_migration_responses(), [self.response])

    def test_identical_code_does_not_write_or_refresh_eviction_order(self) -> None:
        """Treat an equal code object as unchanged while persisting a changed code."""
        with patch('src.database.db_relay_migration_responses.RelayLimits',
                   spec=RelayLimits, MIGRATION_RESPONSE_CACHE_SIZE=2):
            self.responses.add_confirmation_code(self.alice, self.destination, self.code)
            self.responses.add_confirmation_code(self.bob, self.destination, self.code)
            with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
                self.responses.add_confirmation_code(self.alice, self.destination, ConfirmationCodeMigration.from_hex('0af'))
            self.responses.add_confirmation_code(self.carol, self.destination, self.code)
        self.assertEqual(self.responses.get_confirmation_codes(),
                         [(self.bob, self.destination, self.code), (self.carol, self.destination, self.code)])
        changed_code = ConfirmationCodeMigration.from_hex('0be')
        self.responses.add_confirmation_code(self.bob, self.destination, changed_code)
        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_confirmation_codes(),
                         [(self.carol, self.destination, self.code), (self.bob, self.destination, changed_code)])

    def test_dismissal_preserves_codes_and_an_absent_contact_does_not_write(self) -> None:
        """Persist only an actual reply dismissal and retain its local code association."""
        bob = replace(self.response, contact_address=self.bob)
        self.responses.add_migration_response(self.response)
        self.responses.add_migration_response(bob)
        self.responses.add_confirmation_code(self.alice, self.destination, self.code)
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            self.assertFalse(self.responses.remove_migration_response(self.carol))
        self.assertTrue(self.responses.remove_migration_response(self.alice))
        self.assertFalse(self.responses.remove_migration_response(self.alice))
        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [bob])
        self.assertEqual(restored.get_confirmation_codes(), [(self.alice, self.destination, self.code)])

    def test_reopening_a_dismissed_reply_persists_for_the_matching_destination(self) -> None:
        """Accept a dismissed reply again after reopening its exact migration route."""
        self.responses.add_migration_response(self.response)
        self.assertTrue(self.responses.remove_migration_response(self.alice))

        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertTrue(restored.is_migration_response_dismissed(self.response))
        other = replace(self.response, new_address=self.other_destination)
        self.assertFalse(restored.is_migration_response_dismissed(other))
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            restored.reopen_migration_response(self.alice, self.other_destination)
        self.assertTrue(restored.is_migration_response_dismissed(self.response))

        restored.reopen_migration_response(self.alice, self.destination)
        self.assertFalse(restored.is_migration_response_dismissed(self.response))
        reopened = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertFalse(reopened.is_migration_response_dismissed(self.response))

    def test_dismissal_eviction_keeps_newer_dismissals_after_restart(self) -> None:
        """Keep only the most recent dismissals when their cache reaches capacity."""
        bob   = replace(self.response, contact_address=self.bob)
        carol = replace(self.response, contact_address=self.carol)
        with patch('src.database.db_relay_migration_responses.RelayLimits',
                   spec=RelayLimits, MIGRATION_RESPONSE_CACHE_SIZE=2):
            for response in (self.response, bob, carol):
                self.responses.add_migration_response(response)
                self.assertTrue(self.responses.remove_migration_response(response.contact_address))
            restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)

        self.assertFalse(restored.is_migration_response_dismissed(self.response))
        self.assertTrue(restored.is_migration_response_dismissed(bob))
        self.assertTrue(restored.is_migration_response_dismissed(carol))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Failed Persistence                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_failed_response_add_does_not_replace_or_evict_replies_or_change_codes(self) -> None:
        """Keep both collections and their ciphertext unchanged when a reply cannot be saved."""
        bob = replace(self.response, contact_address=self.bob)
        self.responses.add_migration_response(self.response)
        self.responses.add_migration_response(bob)
        self.responses.add_confirmation_code(self.alice, self.destination, self.code)
        ciphertext = Path(self.database.path_to_db).read_bytes()
        replacement = replace(self.response, new_address=self.other_destination)
        incoming    = replace(self.response, contact_address=self.carol)
        with patch('src.database.db_relay_migration_responses.RelayLimits',
                   spec=RelayLimits, MIGRATION_RESPONSE_CACHE_SIZE=2):
            for response in (replacement, incoming):
                with self.subTest(response=response), \
                        patch.object(TFCDatabase, 'store_database', side_effect=OSError('Disk full')):
                    with self.assertRaisesRegex(OSError, 'Disk full'):
                        self.responses.add_migration_response(response)
                self.assertEqual(self.responses.get_list_of_migration_responses(), [self.response, bob])
                self.assertEqual(self.responses.get_confirmation_codes(), [(self.alice, self.destination, self.code)])
                self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)
        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [self.response, bob])
        self.assertEqual(restored.get_confirmation_codes(), [(self.alice, self.destination, self.code)])

    def test_failed_code_add_does_not_replace_or_evict_codes_or_change_replies(self) -> None:
        """Publish neither a changed code nor eviction until its storage write succeeds."""
        self.responses.add_migration_response(self.response)
        self.responses.add_confirmation_code(self.alice, self.destination, self.code)
        self.responses.add_confirmation_code(self.bob, self.destination, self.code)
        expected   = self.responses.get_confirmation_codes()
        ciphertext = Path(self.database.path_to_db).read_bytes()
        with patch('src.database.db_relay_migration_responses.RelayLimits',
                   spec=RelayLimits, MIGRATION_RESPONSE_CACHE_SIZE=2):
            for contact in (self.alice, self.carol):
                with self.subTest(contact=contact), \
                        patch.object(TFCDatabase, 'store_database', side_effect=OSError('Disk full')):
                    with self.assertRaisesRegex(OSError, 'Disk full'):
                        self.responses.add_confirmation_code(contact, self.other_destination, self.code)
                self.assertEqual(self.responses.get_confirmation_codes(), expected)
                self.assertEqual(self.responses.get_list_of_migration_responses(), [self.response])
                self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)
        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_confirmation_codes(), expected)
        self.assertEqual(restored.get_list_of_migration_responses(), [self.response])

    def test_failed_dismissal_keeps_the_response_and_code_recoverable(self) -> None:
        """Retain the visible response and local code when dismissal cannot be persisted."""
        self.responses.add_migration_response(self.response)
        self.responses.add_confirmation_code(self.alice, self.destination, self.code)
        ciphertext = Path(self.database.path_to_db).read_bytes()
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Disk full')):
            with self.assertRaisesRegex(OSError, 'Disk full'):
                self.responses.remove_migration_response(self.alice)
        self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)
        self.assertEqual(self.responses.get_list_of_migration_responses(), [self.response])
        self.assertEqual(self.responses.get_confirmation_codes(), [(self.alice, self.destination, self.code)])
        restored = RelayMigrationResponses(self.buffer_key, ProgramID.RP, self.profile)
        self.assertEqual(restored.get_list_of_migration_responses(), [self.response])
        self.assertEqual(restored.get_confirmation_codes(), [(self.alice, self.destination, self.code)])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Input Validation                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_response_add_rejects_invalid_types_addresses_profiles_and_codes_before_writing(self) -> None:
        """Reject malformed or misattributed replies without changing either collection."""
        # Deliberately pass malformed field values through the typed API.
        bad_timestamp : object = 'today'
        bad_address   : object = 7
        bad_code      : object = 'af'

        invalid: tuple[tuple[object, str], ...] = (
            (7, 'response'),
            (replace(self.response, timestamp=cast(datetime, bad_timestamp)), 'timestamp'),
            (replace(self.response, contact_address=cast(str, bad_address)), 'contact_address'),
            (replace(self.response, new_address=cast(str, bad_address)), 'new_address'),
            (replace(self.response, contact_address='invalid'), 'address length'),
            (replace(self.response, new_address=self.destination.upper()), 'lower case'),
            (replace(self.response, profile_address=self.destination), 'another profile'),
            (replace(self.response, confirmation_code=cast(ConfirmationCodeMigration, bad_code)), 'code'),
            (replace(self.response, confirmation_code=cast(ConfirmationCodeMigration, cast(object, ConfirmationCode(b'')))),
             'CodeMigration'),
            (replace(self.response, confirmation_code=cast(ConfirmationCodeMigration, cast(object, ConfirmationCode(b'\xaf\xbe')))),
             'CodeMigration'),
        )
        ciphertext = Path(self.database.path_to_db).read_bytes()
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            for response, message in invalid:
                with self.subTest(response=response):
                    with self.assertRaisesRegex(ValidationError, message):
                        self.responses.add_migration_response(cast(RelayMigrationResponse, response))
            with self.assertRaisesRegex(ValidationError, 'CodeMigration'):
                self.responses.add_migration_response(replace(self.response, confirmation_code=cast(ConfirmationCodeMigration, cast(object, ConfirmationCode(None)))))
        self.assertEqual(self.responses.get_list_of_migration_responses(), [])
        self.assertEqual(self.responses.get_confirmation_codes(), [])
        self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)

    def test_code_add_rejects_invalid_addresses_own_profile_and_malformed_codes_before_writing(self) -> None:
        """Require valid contact and destination identities and a migration confirmation code."""
        invalid: tuple[tuple[object, object, object, str], ...] = (
            (7, self.destination, self.code, 'contact_address'),
            (self.alice, 7, self.code, 'new_address'),
            ('invalid', self.destination, self.code, 'address length'),
            (self.alice, 'invalid', self.code, 'address length'),
            (self.alice.upper(), self.destination, self.code, 'lower case'),
            (self.alice, self.destination + ' ', self.code, 'address length'),
            (self.alice, self.profile.onion_address, self.code, 'different new profile'),
            (self.alice, self.destination, 'af', 'code'),
            (self.alice, self.destination, ConfirmationCode(b''), 'CodeMigration'),
            (self.alice, self.destination, ConfirmationCode(b'\xaf\xbe'), 'CodeMigration'),
        )
        ciphertext = Path(self.database.path_to_db).read_bytes()
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            for contact, new, code, message in invalid:
                with self.subTest(contact=contact, new=new, code=code):
                    with self.assertRaisesRegex(ValidationError, message):
                        self.responses.add_confirmation_code(cast(str, contact), cast(str, new),
                                                             cast(ConfirmationCodeMigration, code))
            with self.assertRaisesRegex(ValidationError, 'CodeMigration'):
                self.responses.add_confirmation_code(self.alice, self.destination, cast(ConfirmationCodeMigration, cast(object, ConfirmationCode(None))))
        self.assertEqual(self.responses.get_confirmation_codes(), [])
        self.assertEqual(self.responses.get_list_of_migration_responses(), [])
        self.assertEqual(Path(self.database.path_to_db).read_bytes(), ciphertext)

    def test_dismissal_rejects_invalid_contact_addresses_without_writing(self) -> None:
        """Validate dismissal identities even when no response is present."""
        cases: tuple[tuple[object, str], ...] = ((7, 'contact_address'),
                                                 ('invalid', 'address length'),
                                                 (self.alice.upper(), 'lower case'))
        with patch.object(TFCDatabase, 'store_database', side_effect=OSError('Unexpected write')):
            for contact, message in cases:
                with self.subTest(contact=contact):
                    with self.assertRaisesRegex(ValidationError, message):
                        self.responses.remove_migration_response(cast(str, contact))
        self.assertEqual(self.responses.get_list_of_migration_responses(), [])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Stored Record Validation                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_load_rejects_invalid_utf8_and_json_with_the_original_cause(self) -> None:
        """Translate malformed encoded cache contents without hiding their cause."""
        for plaintext, cause in ((b'\xff', UnicodeDecodeError), (b'{', json.JSONDecodeError)):
            with self.subTest(plaintext=plaintext):
                with self.assertRaisesRegex(ValidationError, 'invalid JSON') as raised:
                    self.load_plaintext(plaintext)
                self.assertIsInstance(raised.exception.__cause__, cause)

    def test_load_rejects_missing_extra_and_nonmapping_top_level_layouts(self) -> None:
        """Require exactly the response and local confirmation-code collections."""
        invalid: tuple[object, ...] = ([], {}, {'responses': []},
                                      {'responses': [], 'confirmation_codes': [], 'extra': 1})
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValidationError, 'invalid layout'):
                    self.load_plaintext(json.dumps(payload).encode())

    def test_load_rejects_nonlists_and_over_limit_lists_for_both_collections(self) -> None:
        """Reject malformed or oversized collections before attempting record validation."""
        invalid: tuple[object, ...] = ({}, [None] * (RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE + 1))
        for collection in ('responses', 'confirmation_codes'):
            for entries in invalid:
                if collection == 'responses':
                    payload = {'responses': entries, 'confirmation_codes': []}
                else:
                    payload = {'responses': [], 'confirmation_codes': entries}
                with self.subTest(collection=collection, entries=entries):
                    with self.assertRaisesRegex(ValidationError, 'invalid record list'):
                        self.load_plaintext(json.dumps(payload).encode())

    def test_load_rejects_malformed_response_records_and_duplicate_contacts(self) -> None:
        """Reject missing or extra response fields and duplicate contact identities."""
        record: dict[str, object] = {'timestamp': self.timestamp.isoformat(), 'contact_address': self.alice,
                                    'new_address': self.destination, 'confirmation_code': None}
        invalid: tuple[tuple[object, str], ...] = (
            ([[]], 'invalid response'),
            ([{'timestamp': self.timestamp.isoformat(), 'contact_address': self.alice,
               'new_address': self.destination}], 'invalid response'),
            ([dict(record, extra=1)], 'invalid response'),
            ([record, record], 'duplicate contact'),
        )
        for records, message in invalid:
            with self.subTest(records=records):
                payload = {'responses': records, 'confirmation_codes': []}
                with self.assertRaisesRegex(ValidationError, message):
                    self.load_plaintext(json.dumps(payload).encode())

    def test_load_rejects_invalid_response_timestamps_and_addresses_without_repairs(self) -> None:
        """Reject wrong field types and timestamps or identities with unexpected spellings."""
        record: dict[str, object] = {'timestamp': self.timestamp.isoformat(), 'contact_address': self.alice,
                                    'new_address': self.destination, 'confirmation_code': None}
        invalid: tuple[tuple[str, object, str], ...] = (
            ('timestamp', 7, 'timestamp'),
            ('timestamp', 'yesterday', 'invalid timestamp'),
            ('timestamp', '2026-10-08T12:34:56.123456Z', 'timestamp did not match the saved ISO format'),
            ('contact_address', 7, 'contact_address'),
            ('new_address', 7, 'new_address'),
            ('contact_address', 'invalid', 'address length'),
            ('new_address', 'invalid', 'address length'),
            ('contact_address', self.alice.upper(), 'lower case'),
            ('new_address', self.destination + ' ', 'address length'),
        )
        for field, value, message in invalid:
            changed = dict(record)
            changed[field] = value
            with self.subTest(field=field, value=value):
                payload = {'responses': [changed], 'confirmation_codes': []}
                with self.assertRaisesRegex(ValidationError, message):
                    self.load_plaintext(json.dumps(payload).encode())

    def test_load_rejects_malformed_code_records_invalid_profiles_and_duplicate_contacts(self) -> None:
        """Require a unique contact and valid destination for each stored local code."""
        record: dict[str, object] = {'contact_address': self.alice, 'new_address': self.destination, 'code': '0af'}
        invalid: tuple[tuple[object, str], ...] = (
            ([[]], 'invalid code record'),
            ([{'contact_address': self.alice, 'new_address': self.destination}], 'invalid code record'),
            ([dict(record, extra=1)], 'invalid code record'),
            ([dict(record, contact_address=7)], 'contact_address'),
            ([dict(record, new_address=7)], 'new_address'),
            ([dict(record, contact_address='invalid')], 'address length'),
            ([dict(record, new_address='invalid')], 'address length'),
            ([dict(record, contact_address=self.alice.upper())], 'lower case'),
            ([dict(record, new_address=self.destination + ' ')], 'address length'),
            ([dict(record, new_address=self.profile.onion_address)], 'different new profile'),
            ([record, record], 'duplicate code contact'),
        )
        for records, message in invalid:
            with self.subTest(records=records):
                payload = {'responses': [], 'confirmation_codes': records}
                with self.assertRaisesRegex(ValidationError, message):
                    self.load_plaintext(json.dumps(payload).encode())

    def test_load_rejects_malformed_and_duplicate_dismissal_records(self) -> None:
        """Require exactly one pair of addresses per dismissed migration route."""
        record = [self.alice, self.destination]
        invalid: tuple[tuple[object, str], ...] = (
            ([self.alice], 'invalid dismissal'),
            ([[self.alice]], 'invalid dismissal'),
            ([record, record], 'duplicate dismissal'),
        )
        for dismissals, message in invalid:
            with self.subTest(dismissals=dismissals):
                payload = {'responses': [], 'confirmation_codes': [], 'dismissed_responses': dismissals}
                with self.assertRaisesRegex(ValidationError, message):
                    self.load_plaintext(json.dumps(payload).encode())

    def test_load_rejects_invalid_or_uppercase_hex_codes_in_both_collections(self) -> None:
        """Reject codes with unexpected letter case or whitespace."""
        invalid: tuple[tuple[object, str], ...] = (
            (7, 'confirmation_code'), ('', 'invalid code'), ('gg', 'invalid code'),
            ('a', 'invalid code'), ('af00', 'invalid code'), ('0AF', 'must use three lowercase hexadecimal digits'),
            ('0a f', 'invalid code'), (' 0af ', 'invalid code'),
        )
        for collection in ('responses', 'confirmation_codes'):
            for value, message in invalid:
                if collection == 'responses':
                    record = {'timestamp': self.timestamp.isoformat(), 'contact_address': self.alice,
                              'new_address': self.destination, 'confirmation_code': value}
                    payload = {'responses': [record], 'confirmation_codes': []}
                else:
                    record = {'contact_address': self.alice, 'new_address': self.destination, 'code': value}
                    payload = {'responses': [], 'confirmation_codes': [record]}
                with self.subTest(collection=collection, value=value):
                    with self.assertRaisesRegex(ValidationError, message):
                        self.load_plaintext(json.dumps(payload).encode())


if __name__ == '__main__':
    unittest.main()
