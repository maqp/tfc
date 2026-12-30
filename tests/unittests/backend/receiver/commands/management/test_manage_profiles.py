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

from queue import Queue
from types import SimpleNamespace
from typing import Any, Callable, cast
from unittest.mock import call, Mock

from src.backend.receiver.commands.management.manage_profiles import (
    parse_profile_create,
    parse_profile_id,
    parse_profile_rename,
    parse_profile_snapshot,
    ParsedProfileSnapshot,
    profile_create,
    profile_delete,
    profile_rename,
    profile_select,
    profile_snapshot,
)
from src.backend.transmitter.commands.management.manage_profiles import (
    profile_delete_command,
    profile_rename_command,
    profile_select_command,
    ProfileSnapshotPayload,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.entities.profile import ProfileReplica
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import RxQueue
from src.common.statics import RxCommand
from src.common.types_custom import IntOrderNo, IntOrderNoPinned
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_profiles import ProfileDirectory
from src.database.rekeying import DatabaseRekeying


def replica(seed: int, name: str, order: int, generation: int = 0) -> ProfileReplica:
    """Create a deterministic public profile record."""
    profile_id = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(bytes([seed]) * 32))
    return ProfileReplica(profile_id, name, IntOrderNo(order), generation)


class Directory:
    """Record profile-directory mutations while retaining current IDs."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.ids: list[OnionPublicKeyProfile] = []

    def begin_profile_update(self, migration: DatabaseRekeying) -> None:
        """Accept the migration shared by the recording dependent stores."""

    def end_profile_update(self) -> None:
        """Finish the recording directory's staged update."""

    def apply_snapshot(self, profiles: tuple[ProfileReplica, ...], active: OnionPublicKeyProfile) -> None:
        """Record atomic replacement."""
        self.calls.append(('snapshot', profiles, active))
        self.ids = [profile.profile_pub_key for profile in profiles]

    def add_profile(self, profile: ProfileReplica) -> None:
        """Record profile creation."""
        self.calls.append(('create', profile))
        self.ids.append(profile.profile_pub_key)

    def rename_profile(self, profile_id: OnionPublicKeyProfile, name: str, generation: int) -> None:
        """Record a generation-bound rename."""
        self.calls.append(('rename', profile_id, name, generation))

    def remove_profile(self, profile_id: OnionPublicKeyProfile) -> None:
        """Record profile deletion."""
        self.calls.append(('delete', profile_id))
        self.ids.remove(profile_id)

    def select_profile(self, profile_id: OnionPublicKeyProfile) -> None:
        """Record profile selection."""
        self.calls.append(('select', profile_id))

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return retained public identities."""
        return tuple(self.ids)


class TestProfileSnapshotParsing(unittest.TestCase):
    """Test snapshot framing, unique profiles, ordering, and active profile selection."""

    def setUp(self) -> None:
        """Create two ordered public profile replicas."""
        self.work        = replica(0x11, 'Work', 0, 2)
        self.cypherpunks = replica(0x21, 'Cypherpunks', 1, 3)

    def test_parser_preserves_exact_count_active_id_and_records(self) -> None:
        """Parse the independently framed authenticated snapshot."""
        payload = ((2).to_bytes(8)
                   + self.cypherpunks.profile_pub_key.public_bytes_raw
                   + self.work.serialize()
                   + self.cypherpunks.serialize())
        parsed = parse_profile_snapshot(payload)
        self.assertEqual(parsed.profiles, (self.work, self.cypherpunks))
        self.assertEqual(parsed.active_profile_pub_key, self.cypherpunks.profile_pub_key)

    def test_parser_rejects_truncation_surplus_old_prefix_and_declared_count(self) -> None:
        """Reject malformed framing before replacing trusted profile state."""
        valid = ProfileSnapshotPayload((self.work,), self.work.profile_pub_key).serialize()
        cases = [valid[:-1], valid + b'\x00', b'\x01' + valid,
                 bytes(8) + valid[8:],
                 (4_001).to_bytes(8) + valid[8:]]
        for payload in cases:
            with self.subTest(length=len(payload)), self.assertRaises(ValidationError):
                parse_profile_snapshot(payload)

    def test_snapshot_value_rejects_invalid_container_records_identity_and_sets(self) -> None:
        """Reject ambiguous identities, names, order, and active selection."""
        wrong_order = ProfileReplica(self.cypherpunks.profile_pub_key, 'Cypherpunks', IntOrderNo(2), 0)

        cases: list[tuple[object, object, str]] = [
            ([self.work],              self.work.profile_pub_key,        'records must be a tuple'),
            ((),                       self.work.profile_pub_key,        'count is invalid'),
            ((self.work,) * 4_001,     self.work.profile_pub_key,        'count is invalid'),
            ((object(),),              self.work.profile_pub_key,        'invalid record'),
            ((self.work,),             object(),                         'invalid active'),
            ((self.work, ProfileReplica(self.work.profile_pub_key,        'Other', IntOrderNo(1), 0)), self.work.profile_pub_key, 'duplicate IDs'),
            ((self.work, ProfileReplica(self.cypherpunks.profile_pub_key, 'work',  IntOrderNo(1), 0)), self.work.profile_pub_key, 'duplicate names'),
            ((self.work, wrong_order), self.work.profile_pub_key,        'ordering is invalid'),
            ((self.work,),             self.cypherpunks.profile_pub_key, 'active ID is absent')]

        for profiles, active, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                ParsedProfileSnapshot(cast(tuple[ProfileReplica, ...], profiles), cast(OnionPublicKeyProfile, active))

    def test_incremental_parsers_accept_exact_records_and_reject_spare_order(self) -> None:
        """Parse exact create, rename, and identity payloads."""
        self.assertEqual(parse_profile_create(self.work.serialize()), self.work)
        renamed = ProfileReplica(self.work.profile_pub_key, '4Alice', IntOrderNo(0), 7)
        self.assertEqual(parse_profile_rename(renamed.serialize()), renamed)
        self.assertEqual(parse_profile_id(self.work.profile_pub_key.public_bytes_raw), self.work.profile_pub_key)
        with self.assertRaisesRegex(ValidationError, 'non-zero unused order'):
            parse_profile_rename(ProfileReplica(self.work.profile_pub_key, '4Alice', IntOrderNo(2), 7).serialize())

    def test_rename_rejects_a_nonzero_unused_pinned_order(self) -> None:
        """Reject pinning metadata carried in the spare fields of a rename command."""
        renamed = ProfileReplica(self.work.profile_pub_key, '4Alice', IntOrderNo(0), 7, IntOrderNoPinned(1))
        with self.assertRaisesRegex(ValidationError, 'non-zero unused pinned order'):
            parse_profile_rename(renamed.serialize())


class TestProfileHandlers(unittest.TestCase):
    """Test atomic directory changes and dependent store synchronization."""

    def setUp(self) -> None:
        """Create recording repositories and one public profile."""
        self.profile   = replica(0x31, 'Work', 0)
        self.directory = Directory()
        self.contacts  = SimpleNamespace(store_contacts     = Mock(),
                                         begin_key_exchange = Mock(return_value=Mock(spec=DatabaseRekeying)),
                                         end_key_exchange   = Mock())
        self.groups    = SimpleNamespace(store_groups         = Mock(),
                                         begin_profile_update = Mock(),
                                         end_profile_update   = Mock())
        self.keys      = SimpleNamespace(update_profiles         = Mock(),
                                         begin_key_exchange      = Mock(),
                                         end_key_exchange        = Mock(),
                                         verify_rekeyed_database = Mock())

    def test_snapshot_applies_before_persisting_dependents_and_key_scope(self) -> None:
        """Replace the directory and synchronize every profile-owned database."""
        second  = replica(0x41, 'Cypherpunks', 1)
        command = SerializedCommand(RxCommand.PROFILE_SNAPSHOT,
                                    ProfileSnapshotPayload((self.profile, second), second.profile_pub_key).serialize())
        profile_snapshot(command,
                         cast(ProfileDirectory, cast(object, self.directory)),
                         cast(ContactList, cast(object, self.contacts)),
                         cast(GroupList, cast(object, self.groups)),
                         cast(KeyStore, cast(object, self.keys)))
        self.assertEqual(self.directory.calls,
                         [('snapshot', (self.profile, second),
                           second.profile_pub_key)])
        self.contacts.store_contacts.assert_called_once_with()
        self.groups.store_groups    .assert_called_once_with()
        self.keys.update_profiles   .assert_called_once_with((self.profile.profile_pub_key, second.profile_pub_key))
        migration = self.contacts.begin_key_exchange.return_value
        migration.commit_profiles.assert_called_once_with()
        migration.complete.assert_called_once_with(self.keys.verify_rekeyed_database)

    def test_incremental_handlers_mutate_exact_profile_and_queue_selection(self) -> None:
        """Apply create, rename, select, and delete with exact public identity."""
        queues = SimpleNamespace(receiver_profile_selection=Queue())

        profiles = cast(ProfileDirectory, cast(object, self.directory))
        contacts = cast(ContactList, cast(object, self.contacts))
        groups   = cast(GroupList, cast(object, self.groups))
        keys     = cast(KeyStore, cast(object, self.keys))

        profile_create(SerializedCommand(RxCommand.PROFILE_CREATE, self.profile.serialize()),
                       profiles, contacts, groups, keys)

        renamed = ProfileReplica(self.profile.profile_pub_key, '4Alice', IntOrderNo(0), 4)

        profile_rename(profile_rename_command(renamed), profiles)

        profile_select(profile_select_command(self.profile.profile_pub_key),
                       profiles, cast(RxQueue, cast(object, queues)))

        profile_delete(profile_delete_command(self.profile.profile_pub_key),
                       profiles, contacts, groups, keys)

        self.assertEqual(self.directory.calls,
                         [('create', self.profile),
                          ('rename', self.profile.profile_pub_key, '4Alice', 4),
                          ('select', self.profile.profile_pub_key),
                          ('delete', self.profile.profile_pub_key)])

        self.assertEqual(self.contacts.store_contacts.call_count, 2)
        self.assertEqual(self.groups.store_groups.call_count, 2)
        self.assertEqual(self.keys.update_profiles.call_args_list,
                         [call((self.profile.profile_pub_key,)), call(())])

        self.assertEqual(queues.receiver_profile_selection.get_nowait(), self.profile.profile_pub_key.public_bytes_raw)

    def test_optional_dependents_and_selection_queue_can_be_absent(self) -> None:
        """Permit directory-only startup and incremental operations."""
        snapshot = SerializedCommand(RxCommand.PROFILE_SNAPSHOT,
                                     ProfileSnapshotPayload((self.profile,), self.profile.profile_pub_key).serialize())
        profiles = cast(ProfileDirectory, cast(object, self.directory))

        profile_snapshot(snapshot, profiles)
        profile_create(SerializedCommand(RxCommand.PROFILE_CREATE, self.profile.serialize()), profiles)
        profile_select(profile_select_command(self.profile.profile_pub_key), profiles)

        self.directory.ids = [self.profile.profile_pub_key]
        profile_delete(profile_delete_command(self.profile.profile_pub_key), profiles)
        self.assertEqual([item[0] for item in self.directory.calls], ['snapshot', 'create', 'select', 'delete'])

    def test_handlers_translate_each_invalid_payload_without_mutation(self) -> None:
        """Convert parser failures to command-specific soft errors."""
        handlers: list[tuple[Callable[[SerializedCommand, ProfileDirectory], None], str]] = [
            (profile_snapshot, 'snapshot'),
            (profile_create,   'creation'),
            (profile_rename,   'rename'),
            (profile_delete,   'deletion'),
            (profile_select,   'selection')]
        profiles = cast(ProfileDirectory, cast(object, self.directory))
        for handler, message in handlers:
            command = SerializedCommand(RxCommand.PROFILE_CREATE, b'invalid')
            with self.subTest(handler=handler), self.assertRaisesRegex(SoftError, message):
                handler(command, profiles)
        self.assertEqual(self.directory.calls, [])


if __name__ == '__main__':
    unittest.main()
