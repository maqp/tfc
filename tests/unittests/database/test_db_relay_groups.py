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

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional as O
from unittest.mock import patch

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, DBName, ProgramID
from src.common.types_custom import BoolReplaceDB
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase
from src.database.db_relay_groups import RelayGroupStructures
from tests.factories import nick_to_contact_pub_key


class MemoryBufferDatabase(TFCBufferKeyDatabase):
    """Retain BufferKey-database plaintext while modeling its path."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create an in-memory database backed by a path marker."""
        self._path_to_db : str      = str(path)
        self.plaintext   : O[bytes] = plaintext
        self.store_calls : int      = 0
        super().__init__('relay_groups', BufferKey(b'\x70' * 32), ProgramID.RP)
        if plaintext is not None:
            path.touch()

    @property
    def database_dir(self) -> str:
        """Return the test-specific database directory."""
        return str(Path(self._path_to_db).parent)

    @property
    def path_to_db(self) -> str:
        """Return the test-specific database path."""
        return self._path_to_db

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Retain plaintext and record one database write."""
        self.plaintext = data_to_write
        self.store_calls += 1
        Path(self.path_to_db).touch()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the previously retained plaintext."""
        if self.plaintext is None:
            raise RuntimeError('The test database had no stored plaintext.')
        if max_bytes is not None and len(self.plaintext) > max_bytes:
            raise AssertionError('Test database exceeded its byte limit.')
        return self.plaintext


class TestRelayGroupStructures(unittest.TestCase):
    """Test event processing, queries, persistence, and input validation."""

    def setUp(self) -> None:
        """Create isolated storage and deterministic valid group identities."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.group_one = GroupID(b'one1').hr_value
        self.group_two = GroupID(b'two2').hr_value
        self.alice     = nick_to_contact_pub_key('Alice').onion_address
        self.bob       = nick_to_contact_pub_key('Bob').onion_address
        self.charlie   = nick_to_contact_pub_key('Charlie').onion_address
        self.profile   = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x81' * 32))

    def build(self,
              plaintext : O[bytes] = None,
              create    : bool     = True,
              ) -> tuple[RelayGroupStructures, MemoryBufferDatabase]:
        """Construct a cache using persistent in-memory BufferKey storage."""
        database = MemoryBufferDatabase(Path(self.directory.name) / 'relay_groups', plaintext)
        with patch('src.database.db_relay_groups.TFCBufferKeyDatabase', return_value=database):
            groups = RelayGroupStructures(BufferKey(b'\x71' * 32),
                                          ProgramID.RP,
                                          create=create,
                                          profile_pub_key=self.profile)
        return groups, database

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Event Processing                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_complete_add_and_remove_events_maintain_distinct_actor_claims(self) -> None:
        """Replace complete claims and apply incremental changes without duplicates."""
        groups, database = self.build()
        groups.apply_event(self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (self.alice,))
        groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_INVITE, (self.alice, self.charlie))
        groups.apply_event(self.group_one, '', DatagramHeader.GROUP_ADD_MEMBER, (self.alice, self.bob))
        groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_REM_MEMBER, (self.alice,))

        self.assertEqual(groups.local_members(self.group_one), (self.alice, self.bob))
        self.assertEqual(groups.get_claim(self.group_one, self.bob), (self.charlie,))
        self.assertTrue(groups.requester_is_local_group_member(self.group_one, self.alice))
        self.assertFalse(groups.requester_is_local_group_member(self.group_one, ''))
        self.assertEqual(list(groups.iter_claims()), [
            (self.group_one, '', (self.alice, self.bob)),
            (self.group_one, self.bob, (self.charlie,)),
        ])
        expected_payload = {'groups': {
            self.group_one: {'': [self.alice, self.bob], self.bob: [self.charlie]},
        }}
        self.assertEqual(database.load_database(),
                         json.dumps(expected_payload,
                                    separators = (',', ':'),
                                    sort_keys  = True).encode())

    def test_exit_removes_a_remote_claim_or_entire_local_group(self) -> None:
        """Remove only the exiting actor unless the local actor exits the group."""
        groups, database = self.build()
        groups.apply_event(self.group_one, '', DatagramHeader.GROUP_JOIN, (self.alice,))
        groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_STRUCTURE, (self.alice,))

        groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_EXIT_GROUP, ())
        self.assertEqual(groups.local_members(self.group_one), (self.alice,))
        self.assertEqual(groups.get_claim(self.group_one, self.bob), ())

        groups.apply_event(self.group_two, self.bob, DatagramHeader.GROUP_STRUCTURE, (self.charlie,))
        groups.apply_event(self.group_two, self.bob, DatagramHeader.GROUP_EXIT_GROUP, ())
        self.assertEqual(groups.get_claim(self.group_two, self.bob), ())

        groups.apply_event(self.group_one, '', DatagramHeader.GROUP_EXIT_GROUP, ())
        self.assertEqual(list(groups.iter_claims()), [])
        store_calls = database.store_calls
        groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_EXIT_GROUP, ())
        groups.remove_group(self.group_one)
        self.assertEqual(database.store_calls, store_calls)

    def test_group_deletion_retains_claims_on_write_failure_and_can_be_retried(self) -> None:
        """Keep both local and remote claims until the deletion reaches storage."""
        groups, database = self.build()
        groups.apply_event(self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (self.alice,))
        groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_STRUCTURE, (self.alice,))
        groups.apply_event(self.group_two, '', DatagramHeader.GROUP_STRUCTURE, ())
        original_claims = list(groups.iter_claims())
        with patch.object(database, 'store_database', side_effect=OSError('read only')):
            with self.assertRaises(OSError):
                groups.remove_group(self.group_one)
        self.assertEqual(list(groups.iter_claims()), original_claims)

        groups.remove_group(self.group_one)
        reloaded, _database = self.build(database.load_database())
        self.assertEqual(list(reloaded.iter_claims()), [(self.group_two, '', ())])

    def test_reconciliation_removes_only_groups_absent_from_authoritative_snapshot(self) -> None:
        """Retain snapshot groups and return removed IDs in deterministic order."""
        groups, database = self.build()
        groups.apply_event(self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (self.alice,))
        groups.apply_event(self.group_two, '', DatagramHeader.GROUP_STRUCTURE, (self.bob,))

        self.assertEqual(groups.reconcile_groups({self.group_two}), (self.group_one,))
        self.assertEqual(groups.local_members(self.group_one), ())
        self.assertEqual(groups.local_members(self.group_two), (self.bob,))
        calls_after_removal = database.store_calls
        self.assertEqual(groups.reconcile_groups({self.group_two}), ())
        self.assertEqual(database.store_calls, calls_after_removal)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Persistence and Restoration                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_existing_database_round_trips_sorted_claims(self) -> None:
        """Load stored JSON and expose claims sorted by group then actor."""
        groups, database = self.build()
        groups.apply_event(self.group_two, self.bob, DatagramHeader.GROUP_STRUCTURE, (self.charlie,))
        groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_STRUCTURE, (self.alice,))
        groups.apply_event(self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (self.bob,))

        restored, restored_database = self.build(database.load_database())

        self.assertEqual(list(restored.iter_claims()), [
            (self.group_one, '', (self.bob,)),
            (self.group_one, self.bob, (self.alice,)),
            (self.group_two, self.bob, (self.charlie,)),
        ])
        self.assertEqual(restored_database.store_calls, 0)

    def test_absent_database_is_not_created_when_requested(self) -> None:
        """Expose an empty cache without persisting when creation is disabled."""
        groups, database = self.build(create=False)

        self.assertEqual(list(groups.iter_claims()), [])
        self.assertEqual(database.store_calls, 0)
        self.assertIsNone(database.plaintext)

    def test_database_factory_uses_profile_specific_name_and_key(self) -> None:
        """Scope the BufferKey database to the supplied Relay profile."""
        database      = MemoryBufferDatabase(Path(self.directory.name) / 'factory')
        buffer_key    = BufferKey(b'\x72' * 32)
        expected_name = profile_buffer_database_name(DBName.RELAY_GROUPS, self.profile)
        with patch('src.database.db_relay_groups.TFCBufferKeyDatabase',
                   return_value=database) as factory:
            RelayGroupStructures(buffer_key, ProgramID.RP, profile_pub_key=self.profile)

        factory.assert_called_once_with(expected_name, buffer_key, ProgramID.RP)
        self.assertEqual(database.store_calls, 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Input Validation                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_public_operations_reject_invalid_event_arguments(self) -> None:
        """Reject malformed IDs, actors, members, headers, and snapshots."""
        groups, database = self.build(create=False)
        invalid_events = (
            (7, '', DatagramHeader.GROUP_STRUCTURE, (), 'ID was not a string'),
            ('not-a-group', '', DatagramHeader.GROUP_STRUCTURE, (), 'ID was invalid'),
            (self.group_one, 7, DatagramHeader.GROUP_STRUCTURE, (), 'actor was not a string'),
            (self.group_one, 'invalid', DatagramHeader.GROUP_STRUCTURE, (), 'actor address was invalid'),
            (self.group_one, '', DatagramHeader.GROUP_STRUCTURE, [], 'members were not provided as a tuple'),
            (self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (7,), 'member address was not a string'),
            (self.group_one, '', DatagramHeader.GROUP_STRUCTURE, ('invalid',), 'member address was invalid'),
            (self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (self.alice, self.alice), 'duplicate member'),
            (self.group_one, '', b'bad', (), 'unsupported header'),
        )
        for group_id, actor, header, members, message in invalid_events:
            with self.subTest(group_id=group_id, actor=actor, header=header, members=members):
                with self.assertRaisesRegex(ValidationError, message):
                    groups.apply_event(group_id, actor, header, members)  # type: ignore[arg-type]

        with self.assertRaisesRegex(ValidationError, 'not provided as a set'):
            groups.reconcile_groups((self.group_one,))  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValidationError, 'actor address was invalid'):
            groups.get_claim(self.group_one, 'invalid')
        self.assertEqual(database.store_calls, 0)

    def test_load_rejects_malformed_json_and_untrusted_record_layouts(self) -> None:
        """Reject malformed stored state rather than coercing a partial cache."""
        valid_claim = {'': [self.alice]}
        invalid_payloads = (
            (b'\xff', 'invalid JSON'),
            (b'{', 'invalid JSON'),
            (json.dumps([]).encode(), 'invalid layout'),
            (json.dumps({'groups': {}, 'extra': 1}).encode(), 'invalid layout'),
            (json.dumps({'groups': []}).encode(), 'invalid group collection'),
            (json.dumps({'groups': {self.group_one: {}}}).encode(), 'invalid group record'),
            (json.dumps({'groups': {self.group_one: []}}).encode(), 'invalid group record'),
            (json.dumps({'groups': {self.group_one: {'': 'not-a-list'}}}).encode(), 'invalid actor claim'),
            (json.dumps({'groups': {self.group_one: {'': [7]}}}).encode(), 'invalid member address'),
            (json.dumps({'groups': {'not-a-group': valid_claim}}).encode(), 'ID was invalid'),
            (json.dumps({'groups': {self.group_one: {'invalid': [self.alice]}}}).encode(), 'actor address was invalid'),
            (json.dumps({'groups': {self.group_one: {'': ['invalid']}}}).encode(), 'member address was invalid'),
            (json.dumps({'groups': {self.group_one: {'': [self.alice, self.alice]}}}).encode(), 'duplicate member'),
        )
        for plaintext, message in invalid_payloads:
            with self.subTest(plaintext=plaintext):
                with self.assertRaisesRegex(ValidationError, message):
                    self.build(plaintext)

    def test_membership_limits_reject_changes_without_mutating_or_storing_claims(self) -> None:
        """Reserve separate local and remote group budgets and bound actor claims."""
        groups, database = self.build()
        third_group = GroupID(b'tri3').hr_value
        with patch('src.database.db_relay_groups.SettingLimitsInt',
                   MAX_NUMBER_OF_GROUPS_MAX        = 1,
                   MAX_NUMBER_OF_CONTACTS_MAX      = 1,
                   MAX_NUMBER_OF_GROUP_MEMBERS_MAX = 2):
            groups.apply_event(self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (self.alice,))
            groups.apply_event(self.group_two, self.bob, DatagramHeader.GROUP_STRUCTURE, (self.alice,))
            groups.apply_event(self.group_one, self.bob, DatagramHeader.GROUP_STRUCTURE, (self.alice,))
            original_claims = list(groups.iter_claims())
            original_writes = database.store_calls

            cases = ((self.group_two, '', 'local group limit'),
                     (third_group, self.charlie, 'remote group limit'),
                     (self.group_one, self.charlie, 'actor claim limit'))
            for group_id, actor, message in cases:
                with self.subTest(message=message):
                    with self.assertRaisesRegex(ValidationError, message):
                        groups.apply_event(group_id, actor, DatagramHeader.GROUP_STRUCTURE, (self.alice,))
                    self.assertEqual(list(groups.iter_claims()), original_claims)
                    self.assertEqual(database.store_calls, original_writes)

    def test_member_limit_is_enforced_at_input_and_claim_storage(self) -> None:
        """Reject oversized membership before either entry point changes the cache."""
        groups, database = self.build(create=False)
        with patch('src.database.db_relay_groups.SettingLimitsInt', MAX_NUMBER_OF_GROUP_MEMBERS_MAX=1):
            with self.assertRaisesRegex(ValidationError, 'member limit'):
                groups.apply_event(self.group_one, '', DatagramHeader.GROUP_STRUCTURE, (self.alice, self.bob))
            with self.assertRaisesRegex(ValidationError, 'member limit'):
                groups._set_membership_claim(GroupID.from_string(self.group_one), '', (self.alice, self.bob))

        self.assertEqual(list(groups.iter_claims()), [])
        self.assertEqual(database.store_calls, 0)

    def test_loading_rejects_excess_groups_and_actor_claims(self) -> None:
        """Apply group and actor budgets to untrusted stored claims as well as events."""
        third_group = GroupID(b'tri3').hr_value
        cases: tuple[tuple[dict[str, dict[str, list[str]]], str], ...] = (
            ({self.group_one: {'': []}, self.group_two: {'': []}, third_group: {'': []}}, 'exceeded the group limit'),
            ({self.group_one: {'': []}, self.group_two: {'': []}}, 'local or remote group limit'),
            ({self.group_one: {self.alice: []}, self.group_two: {self.bob: []}}, 'local or remote group limit'),
            ({self.group_one: {'': [], self.alice: [], self.bob: []}}, 'actor claim limit'),
        )
        with patch('src.database.db_relay_groups.SettingLimitsInt',
                   MAX_NUMBER_OF_GROUPS_MAX        = 1,
                   MAX_NUMBER_OF_CONTACTS_MAX      = 1,
                   MAX_NUMBER_OF_GROUP_MEMBERS_MAX = 2):
            for claims, message in cases:
                with self.subTest(message=message, claims=claims):
                    with self.assertRaisesRegex(ValidationError, message):
                        self.build(json.dumps({'groups': claims}).encode())

    def test_group_id_parser_rejects_text_that_differs_from_its_printable_format(self) -> None:
        """Reject an input that differs from the decoded group ID's printable form."""
        decoded_identity = type('DecodedGroupID', (), {'hr_value': 'expected'})()
        with patch('src.database.db_relay_groups.GroupID.from_string', return_value=decoded_identity):
            with self.assertRaisesRegex(ValidationError, 'did not match its printable format'):
                RelayGroupStructures._parse_group_id('alternate')

    def test_load_rejects_distinct_keys_that_decode_to_the_same_group_id(self) -> None:
        """Reject two JSON keys when the GroupID parser resolves them to one identity."""
        class CollidingGroupID:
            """Model two textual inputs resolving to the same validated group identity."""

            def __init__(self, value: str) -> None:
                self.hr_value = value

            @classmethod
            def from_string(cls, value: str) -> 'CollidingGroupID':
                """Return a colliding identity that preserves its input text."""
                return cls(value)

            def __hash__(self) -> int:
                return 1

            def __eq__(self, other: object) -> bool:
                return isinstance(other, CollidingGroupID)

        plaintext = json.dumps({'groups': {
            'first': {'': [self.alice]},
            'second': {'': [self.bob]},
        }}).encode()
        with patch('src.database.db_relay_groups.GroupID', CollidingGroupID):
            with self.assertRaisesRegex(ValidationError, 'duplicate group ID'):
                self.build(plaintext)
