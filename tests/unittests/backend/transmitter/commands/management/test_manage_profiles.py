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

from collections.abc import Callable
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest.mock import Mock, patch

from src.backend.transmitter.commands.management.manage_profiles import (
    profile_create_command,
    profile_delete_command,
    profile_display,
    profile_rename_command,
    PROFILE_RENAME_UNUSED_ORDER,
    profile_select_command,
    profile_snapshot_command,
    ProfileDeletionImpact,
    ProfileManagementBackend,
    ProfileSnapshotPayload,
    relay_profile_snapshot,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode, ConfirmationCodeMigration
from src.common.entities.contact import Contact
from src.common.entities.profile import disabled_weekly_schedule, Profile, ProfileReplica, ProfileScheduleRow
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import KexStatus, KeyDBMgmt, RxCommand
from src.common.types_custom import BoolAllowContactRequests, BoolContactIsBlocked, IntOrderNo
from src.database.db_contacts import ContactList
from src.database.db_keys import KeyStore
from src.database.db_onion import ProfileList
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.datagrams.tx_rp.command.hide_migration_ccode import DatagramHideMigrationCCode
from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline, DatagramRelayTakeProfileOffline
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord
from tests.factories import create_contact, nick_to_contact_pub_key


def create_profile(seed: int, name: str, *, order: int = 0, generation: int = 0) -> Profile:
    """Create a deterministic real profile."""
    return Profile(name=name,
                   onion_private_key=OnionServicePrivateKey(bytes([seed]) * 32),
                   order_no=IntOrderNo(order),
                   generation=generation)


def real_profile_list(*profiles: Profile, active: O[Profile] = None) -> ProfileList:
    """Construct an in-memory ProfileList without touching its encrypted database."""
    profile_list = ProfileList.__new__(ProfileList)
    profile_map  = {profile.profile_pub_key: profile for profile in profiles}
    setattr(profile_list, '_ProfileList__profiles', profile_map)
    setattr(profile_list, '_ProfileList__active_profile_id', (active or profiles[0]).profile_pub_key)
    setattr(profile_list, '_ProfileList__confirmation_codes',
            {profile.profile_pub_key: ConfirmationCode(bytes([index]))
             for index, profile in enumerate(profiles, start=1)})
    setattr(profile_list, '_ProfileList__delivered', set())
    setattr(profile_list, '_ProfileList__max_profiles', len(profiles))
    return profile_list


class Profiles:
    """Mutable in-memory profile repository for backend orchestration tests."""

    def __init__(self) -> None:
        self.work              = create_profile(0x31, 'Work')
        self.personal          = create_profile(0x41, 'Personal', order=1)
        self.items             = [self.work, self.personal]
        self.active_profile    = self.work
        self.delivered         = False
        self.stored            = 0
        self.marked            : list[OnionPublicKeyProfile] = []

    def __iter__(self) -> Any:
        return iter(self.items)

    @property
    def active_profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the selected profile identity."""
        return self.active_profile.profile_pub_key

    @property
    def has_delivered_profiles(self) -> bool:
        """Return whether Relay setup was confirmed."""
        return self.delivered

    def profile_pub_keys(self) -> tuple[OnionPublicKeyProfile, ...]:
        """Return profile identities in display order."""
        return tuple(profile.profile_pub_key for profile in self.items)

    def get_profile(self, profile_pub_key: OnionPublicKeyProfile) -> Profile:
        """Resolve a profile by its stable identity."""
        return next(profile for profile in self.items if profile.profile_pub_key == profile_pub_key)

    def create_profile(self, name: str, *, desired_online: bool = False) -> Profile:
        """Append a deterministic profile."""
        profile = create_profile(0x51, name, order=len(self.items))
        profile.desired_online = desired_online
        self.items.append(profile)
        return profile

    def rename(self, profile_pub_key: OnionPublicKeyProfile, name: str) -> None:
        """Rename a profile and advance its generation."""
        profile            = self.get_profile(profile_pub_key)
        profile.name       = name
        profile.generation += 1

    def set_active(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Select an existing profile."""
        self.active_profile = self.get_profile(profile_pub_key)

    def delete(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Delete one profile."""
        self.items.remove(self.get_profile(profile_pub_key))

    def store_profiles(self) -> None:
        """Record a persistent write."""
        self.stored += 1

    def mark_delivered(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Record Relay delivery for a profile."""
        self.marked.append(profile_pub_key)

    def confirmation_code(self, _profile_pub_key: OnionPublicKeyProfile) -> ConfirmationCode:
        """Return the deterministic setup confirmation code."""
        _ = self.delivered
        return ConfirmationCode(b'7')


class Backend(ProfileManagementBackend):
    """Compose profile management with deterministic repositories and queues."""

    settings      : Any
    queues        : Any
    contact_list  : Any
    group_list    : Any
    local_key_db  : Any
    master_key    : Any
    onion_service : Any
    pending_keys  : Any
    process_list  : Any

    def __init__(self) -> None:
        self.profiles      = Profiles()
        self.onion_service = SimpleNamespace(profiles=self.profiles, buffer_key=BufferKey(b'B' * 32))
        self.settings      = SimpleNamespace(traffic_masking=False,
                                             allow_contact_requests=BoolAllowContactRequests(True))
        self.local_key_db  = SimpleNamespace(has_keyset=True)
        self.queues        = SimpleNamespace(key_store_mgmt=Queue(), key_mgmt_ack=Queue(),
                                             message_packet=Queue(), packet_tracking_events=Queue())
        self.contact_list  = Mock()
        self.contact_list.get_contacts_for_profile.return_value = []
        self.contact_list.get_list_of_contacts.return_value = []
        self.group_list    = Mock()
        self.group_list.__iter__ = Mock(return_value=iter(()))
        self.pending_keys  = Mock()
        self.pending_keys.get_list_of_pending_keys.return_value = []
        self.master_key    = object()
        self.process_list  = []
        self.move_contact_logs = Mock()


class TestProfileSnapshotPayload(unittest.TestCase):
    """Test bounded Receiver-safe profile snapshot validation and encoding."""

    def setUp(self) -> None:
        """Create two ordered real profile replicas."""
        self.work     = ProfileReplica.from_profile(create_profile(0x11, 'Work', generation=2))
        self.personal = ProfileReplica.from_profile(create_profile(0x21, 'Personal', order=1, generation=3))

    def test_serializes_count_active_id_and_ordered_records(self) -> None:
        """Encode the complete snapshot independently in its documented field order."""
        payload = ProfileSnapshotPayload((self.work, self.personal), self.personal.profile_pub_key)
        expected = (len(payload.profiles).to_bytes(8)
                    + self.personal.profile_pub_key.public_bytes_raw
                    + self.work.serialize() + self.personal.serialize())
        self.assertEqual(payload.serialize(), expected)

    def test_rejects_invalid_container_count_record_and_active_id(self) -> None:
        """Reject malformed outer fields before producing Receiver state."""
        cases: list[tuple[object, object, str]] = [
            ([self.work], self.work.profile_pub_key, 'records must be a tuple'),
            ((), self.work.profile_pub_key, 'count is invalid'),
            ((self.work,) * 4_001, self.work.profile_pub_key, 'count is invalid'),
            ((object(),), self.work.profile_pub_key, 'invalid record'),
            ((self.work,), object(), 'invalid active')]
        for profiles, active, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                ProfileSnapshotPayload(cast(tuple[ProfileReplica, ...], profiles),
                                       cast(OnionPublicKeyProfile, active))

    def test_rejects_duplicate_ids_names_invalid_order_and_absent_active_id(self) -> None:
        """Reject ambiguous identity, display, ordering, and selection state."""
        duplicate_id = ProfileReplica(self.work.profile_pub_key, 'Other', IntOrderNo(1), 0)
        duplicate_name = ProfileReplica(self.personal.profile_pub_key, 'work', IntOrderNo(1), 0)
        wrong_order = ProfileReplica(self.personal.profile_pub_key, 'Personal', IntOrderNo(2), 0)
        cases = [((self.work, duplicate_id), self.work.profile_pub_key, 'duplicate IDs'),
                 ((self.work, duplicate_name), self.work.profile_pub_key, 'duplicate names'),
                 ((self.work, wrong_order), self.work.profile_pub_key, 'ordering is invalid'),
                 ((self.work,), self.personal.profile_pub_key, 'active ID is absent')]
        for profiles, active, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                ProfileSnapshotPayload(profiles, active)


class TestProfileCommandsAndRelaySnapshot(unittest.TestCase):
    """Test exact Receiver commands and privacy-preserving Relay snapshots."""

    def test_profile_display_and_deletion_impact_expose_exact_trusted_state(self) -> None:
        """Project profile fields and distinguish visible deletion blockers from caches."""
        profile = create_profile(0x11, 'Work', generation=4)
        display = profile_display(profile, active=True)
        self.assertEqual(display.profile_pub_key, profile.profile_pub_key.public_bytes_raw.hex())
        self.assertEqual(display.name, 'Work')
        self.assertEqual(display.onion_address, profile.onion_address)
        self.assertEqual(display.truncated_address, f'U:{profile.onion_private_key.short_addr}')
        self.assertTrue(display.active)
        self.assertEqual(display.schedule, disabled_weekly_schedule())
        for impact, blocked in ((ProfileDeletionImpact(1, 0, 0, 0), True),
                                (ProfileDeletionImpact(0, 1, 0, 0), True),
                                (ProfileDeletionImpact(0, 0, 1, 0), False),
                                (ProfileDeletionImpact(0, 0, 0, 1), False),
                                (ProfileDeletionImpact(0, 0, 1, 1), False),
                                (ProfileDeletionImpact(0, 0, 0, 0), False)):
            with self.subTest(impact=impact):
                self.assertEqual(impact.blocks_deletion, blocked)

    def test_receiver_commands_have_exact_headers_and_public_payloads(self) -> None:
        """Serialize public profile state without leaking Source private key material."""
        work     = create_profile(0x11, 'Work', generation=8)
        personal = create_profile(0x21, 'Personal', order=1)
        profiles = real_profile_list(work, personal, active=personal)
        replica  = ProfileReplica.from_profile(work)
        commands = [(profile_snapshot_command(profiles), RxCommand.PROFILE_SNAPSHOT),
                    (profile_create_command(work), RxCommand.PROFILE_CREATE),
                    (profile_rename_command(replica), RxCommand.PROFILE_RENAME),
                    (profile_delete_command(work.profile_pub_key), RxCommand.PROFILE_DELETE),
                    (profile_select_command(work.profile_pub_key), RxCommand.PROFILE_SELECT)]
        for command, header in commands:
            with self.subTest(header=header):
                self.assertEqual(command.raw_bytes[:2], bytes(header))
                self.assertNotIn(work.onion_private_key.raw_private_bytes, command.command_bytes)
        renamed = ProfileReplica.deserialize(commands[2][0].command_bytes)
        self.assertEqual(renamed.order_no, PROFILE_RENAME_UNUSED_ORDER)
        self.assertEqual(renamed.generation, work.generation)

    def test_receiver_command_builders_reject_wrong_domain_types(self) -> None:
        """Reject objects outside each command's typed trust boundary."""
        builders: list[tuple[Callable[..., SerializedCommand], object, str]] = [
            (profile_snapshot_command, object(), 'ProfileList'),
            (profile_create_command, object(), 'Profile'),
            (profile_rename_command, object(), 'ProfileReplica'),
            (profile_delete_command, object(), 'OnionPublicKeyProfile'),
            (profile_select_command, object(), 'OnionPublicKeyProfile')]
        for builder, value, message in builders:
            with self.subTest(builder=builder), self.assertRaisesRegex(ValidationError, message):
                builder(value)

    def test_relay_snapshot_shuffles_profiles_and_partitions_owned_contacts(self) -> None:
        """Shuffle exported profiles while retaining ownership and the active setup code."""
        work     = create_profile(0x11, 'Work')
        personal = create_profile(0x21, 'Personal', order=1)
        profiles = real_profile_list(work, personal, active=work)
        setattr(profiles, '_ProfileList__delivered', {work.profile_pub_key})
        alice = create_contact(profile_pub_key=work.profile_pub_key, kex_status=KexStatus.PUB_KEY_PENDING)
        bob   = create_contact(profile_pub_key=personal.profile_pub_key,
                               kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        contacts = SimpleNamespace(get_list_of_contacts=lambda: [alice, bob])

        with patch('src.backend.transmitter.commands.management.manage_profiles.SystemRandom') as random:
            random.return_value.shuffle.side_effect = list.reverse
            datagram = relay_profile_snapshot(profiles, cast(ContactList, cast(object, contacts)),
                                              BoolAllowContactRequests(False), buffer_key=BufferKey(b'B' * 32))

        self.assertEqual([record.profile_pub_key for record in datagram.profiles],
                         [personal.profile_pub_key, work.profile_pub_key])
        self.assertEqual(datagram.profiles[0].existing_contacts, (bob.onion_pub_key,))
        self.assertEqual(datagram.profiles[1].pending_contacts, (alice.onion_pub_key,))
        self.assertEqual(alice.onion_pub_key, bob.onion_pub_key)
        expected_code = profiles.confirmation_code(work.profile_pub_key)
        self.assertTrue(all(record.confirmation_code == expected_code for record in datagram.profiles))
        serialized = datagram.to_txp_rep_bytes()
        self.assertNotIn(work.name.encode(), serialized)
        self.assertNotIn(alice.nick.value.encode(), serialized)
        self.assertFalse(datagram.allow_contact_requests)

    def test_relay_snapshot_rejects_empty_profiles_and_orphan_contacts(self) -> None:
        """Require an authoritative profile and reject cross-snapshot ownership."""
        class EmptyProfiles:
            """Expose an empty iterable for the invalid snapshot boundary."""

            def __iter__(self) -> Any:
                return iter(())

        with self.assertRaisesRegex(ValidationError, 'at least one profile'):
            relay_profile_snapshot(cast(ProfileList, cast(object, EmptyProfiles())),
                                   cast(ContactList, cast(object, SimpleNamespace())),
                                   BoolAllowContactRequests(True), buffer_key=BufferKey(b'B' * 32))

        work   = create_profile(0x11, 'Work')
        orphan = create_profile(0x21, 'Orphan')
        profiles = real_profile_list(work)
        contact = create_contact(profile_pub_key=orphan.profile_pub_key,
                                 kex_status=KexStatus.PUB_KEY_PENDING)
        contacts = SimpleNamespace(get_list_of_contacts=lambda: [contact])
        with self.assertRaisesRegex(ValidationError, 'profile absent'):
            relay_profile_snapshot(profiles, cast(ContactList, cast(object, contacts)),
                                   BoolAllowContactRequests(True), buffer_key=BufferKey(b'B' * 32))

    def test_relay_snapshot_falls_back_to_first_profile_when_active_id_is_stale(self) -> None:
        """Keep snapshot construction bounded when the in-memory active ID is stale."""
        work     = create_profile(0x11, 'Work')
        personal = create_profile(0x21, 'Personal', order=1)
        stale    = create_profile(0x31, 'Stale').profile_pub_key

        class StaleActiveProfiles:
            """Expose a stale active ID while keeping the stored profile records."""

            active_profile_pub_key = stale

            def __iter__(self) -> Any:
                return iter((work, personal))

            def confirmation_code(self, _profile_pub_key: OnionPublicKeyProfile) -> ConfirmationCode:
                """Return a valid setup code for every retained profile."""
                _ = self.active_profile_pub_key
                return ConfirmationCode(b'1')

        contacts = SimpleNamespace(get_list_of_contacts=lambda: [])
        profiles = StaleActiveProfiles()
        with patch.object(profiles, 'confirmation_code', wraps=profiles.confirmation_code) as confirmation:
            datagram = relay_profile_snapshot(cast(ProfileList, cast(object, profiles)),
                                              cast(ContactList, cast(object, contacts)),
                                              BoolAllowContactRequests(True), buffer_key=BufferKey(b'B' * 32))
        confirmation.assert_called_once_with(work.profile_pub_key)
        self.assertCountEqual([record.profile_pub_key for record in datagram.profiles],
                              [work.profile_pub_key, personal.profile_pub_key])


class TestContactProfileMigration(unittest.TestCase):
    """Test Relay-first migration and Receiver-confirmed promotion of profile ownership."""

    def setUp(self) -> None:
        """Provide real contacts, deterministic confirmation codes, and isolated storage."""
        self.backend = Backend()
        self.source  = self.backend.profiles.work.profile_pub_key
        self.target  = self.backend.profiles.personal.profile_pub_key
        self.code    = ConfirmationCodeMigration.from_hex('0ab')
        self.rx_code = ConfirmationCodeMigration.from_hex('0cd')
        self.backend.settings.max_number_of_contacts = 4

        self.backend.settings.new_message_notify_preview           = True
        self.backend.settings.respect_whisper_msg_by_default       = True
        self.backend.settings.respect_self_destruct_msg_by_default = True

        self.backend.settings.del_msg_on_request = True

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Mock(path_to_db=str(Path(directory.name) / 'contacts'))

        contact_profiles = cast(ProfileList, cast(object, self.backend.profiles))

        self.contacts = ContactList(Mock(), self.backend.settings, contact_profiles, self.database)
        self.contact  = self.add_contact(create_contact(profile_pub_key=self.source))
        self.uid      = WindowUID.for_contact(self.contact)
        self.record   = MigrationRequestRecord(self.source, self.target, (self.contact.onion_pub_key,))
        self.backend.contact_list = Mock(spec=ContactList, wraps=self.contacts)
        self.backend.group_list.get_groups_for_profile.return_value = []
        self.keys = Mock(spec=KeyStore)
        self.key_routes: set[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]] = {(self.source, self.contact.onion_pub_key)}
        self.keys.has_keyset.side_effect = self.has_keys
        self.keys.get_keysets_for_profile.return_value = []

        profiles = {profile.profile_pub_key: profile for profile in self.backend.profiles.items}
        lookup  = patch.object(self.backend.profiles, 'get_profile', side_effect=profiles.__getitem__)
        command = patch('src.backend.transmitter.commands.management.manage_profiles.queue_command')
        relay   = patch('src.backend.transmitter.commands.management.manage_profiles.queue_relay_datagram')
        code    = patch('src.database.db_contacts.choice', side_effect=lambda available: available[0xab % len(available)])
        keys    = patch.object(ProfileManagementBackend, '_synchronized_key_store', return_value=self.keys)
        self.command = command.start()
        self.relay   = relay.start()
        self.generate_code = code.start()
        self.synchronize = keys.start()
        lookup.start()
        for patcher in (lookup, command, relay, code, keys):
            self.addCleanup(patcher.stop)
        self.database.reset_mock()

    def add_contact(self, contact: Contact) -> Contact:
        """Add a contact to the profile's in-memory store without touching encrypted files."""
        self.contacts.add_contact(contact.onion_pub_key, contact.nick, contact.tx_fingerprint, contact.rx_fingerprint,
                                  contact.kex_status, contact.log_messages, contact.file_reception,
                                  contact.notifications, contact.profile_pub_key)
        return self.contacts.get_contact_by_pub_key(contact.onion_pub_key, contact.profile_pub_key)

    def has_keys(self, address: OnionPublicKeyContact, profile: OnionPublicKeyProfile) -> bool:
        """Return exact source and destination key availability."""
        return (profile, address) in self.key_routes

    def prepare_receiver_confirmation(self) -> None:
        """Retain a pending destination and an already queued Receiver code."""
        self.contact.set_migration(self.target, self.code, self.rx_code)

    def assert_completed_migration(self) -> None:
        """Require promotion and final confirmation feedback under the destination UID."""
        self.assertIs(self.contacts.get_contact_by_pub_key(self.contact.onion_pub_key, self.target), self.contact)
        self.assertFalse(self.contacts.has_onion_pub_key(self.contact.onion_pub_key, self.source))
        self.assertIsNone(self.contact.profile_pub_key_migration)
        self.assertIsNone(self.contact.migration_confirmation_code)
        self.assertIsNone(self.contact.receiver_migration_code)
        self.assertEqual(self.command.call_args.args[2],
                         SerializedCommand(RxCommand.KEY_EX_CONFIRM, WindowUID.for_contact(self.contact).raw_bytes))
        closed = self.relay.call_args.args[1]
        self.assertIsInstance(closed, DatagramCloseMigrationResponse)
        self.assertEqual((closed.profile_pub_key, closed.contact_pub_key), (self.source, self.contact.onion_pub_key))

    def test_profile_contact_queries_respect_ownership_and_reject_missing_profiles(self) -> None:
        """Resolve profile hex identities before listing contacts or exporting the public key."""
        profile_hex = self.source.public_bytes_raw.hex()
        self.assertEqual(self.backend.get_profile_contacts(profile_hex), [self.contact])
        self.assertEqual(self.backend.get_profile_public_key(profile_hex), self.source)
        unknown = self.contact.onion_pub_key.public_bytes_raw.hex()
        with self.assertRaisesRegex(ValidationError, 'no longer exists'):
            self.backend.get_profile_contacts(unknown)
        with self.assertRaisesRegex(ValidationError, 'no longer exists'):
            self.backend.get_profile_public_key(unknown)

    def test_request_persists_individual_codes_before_queueing_and_resend_reuses_original(self) -> None:
        """Store every selected contact's original code and keep multicast recipients private."""
        bob    = self.add_contact(create_contact('Bob', profile_pub_key=self.source))
        record = MigrationRequestRecord(self.source, self.target, (self.contact.onion_pub_key, bob.onion_pub_key))
        self.database.reset_mock()

        def assert_persisted(_queues: object, request: DatagramMigrationRequest) -> None:
            """Require migration storage to complete before any public notice is queued."""
            self.database.store_database.assert_called_once()
            persisted = self.contacts.get_contact_by_pub_key(request.pub_key_contact, self.source)
            self.assertEqual(request.confirmation_code, persisted.migration_confirmation_code)

        self.relay.side_effect = assert_persisted
        self.backend.send_migration_request(record)
        self.assertEqual(self.relay.call_count, 2)
        for call, contact in zip(self.relay.call_args_list, (self.contact, bob)):
            datagram = call.args[1]
            self.assertEqual(datagram.migration_request,
                             MigrationRequestRecord(self.source, self.target, (contact.onion_pub_key,)))
            self.assertEqual(datagram.pub_key_contact, contact.onion_pub_key)
            self.assertEqual(contact.profile_pub_key_migration, self.target)
        self.assertNotEqual(self.contact.migration_confirmation_code, bob.migration_confirmation_code)
        self.backend.resend_migration_request(self.contact.onion_address)
        self.assertEqual(self.relay.call_args.args[1].confirmation_code, self.code)
        self.assertEqual(self.generate_code.call_count, 2)
        self.command.assert_not_called()

    def test_request_rejects_missing_profiles_empty_unowned_and_in_progress_contacts(self) -> None:
        """Prevent new attempts from replacing an outstanding Receiver confirmation."""
        unknown = self.contact.onion_pub_key
        missing = OnionPublicKeyProfile(unknown.ed_25519_pub_key)
        cases   = ((MigrationRequestRecord(missing, self.target, (unknown,)), 'profile no longer exists'),
                   (MigrationRequestRecord(self.source, missing, (unknown,)), 'profile no longer exists'),
                   (MigrationRequestRecord(self.source, self.target, ()), 'Select contacts'),
                   (MigrationRequestRecord(self.source, self.target, (nick_to_contact_pub_key('Unknown'),)), 'no longer belongs'))
        for record, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                self.backend.send_migration_request(record)
        self.prepare_receiver_confirmation()
        with self.assertRaisesRegex(ValidationError, 'Finish the Receiver confirmation'):
            self.backend.send_migration_request(self.record)
        self.relay.assert_not_called()
        self.database.store_database.assert_not_called()

    def test_request_rejects_replacing_pending_migration_destination(self) -> None:
        """Preserve the original destination and code when another profile is selected."""
        other = self.backend.profiles.create_profile('Other')
        self.contact.set_migration(other.profile_pub_key, self.code)

        with self.assertRaisesRegex(ValidationError, 'Finish the pending migration'):
            self.backend.send_migration_request(self.record)

        self.assertEqual(self.contact.profile_pub_key_migration, other.profile_pub_key)
        self.assertEqual(self.contact.migration_confirmation_code, self.code)
        self.generate_code.assert_not_called()
        self.database.store_database.assert_not_called()
        self.command.assert_not_called()
        self.relay.assert_not_called()

    def test_request_rejects_blocked_contact_without_changing_migration(self) -> None:
        """Require unblocking before storing or announcing a migration request."""
        self.contact.is_blocked = BoolContactIsBlocked(True)

        with self.assertRaisesRegex(ValidationError, 'Unblock selected contacts'):
            self.backend.send_migration_request(self.record)

        self.assertIsNone(self.contact.profile_pub_key_migration)
        self.assertIsNone(self.contact.migration_confirmation_code)
        self.generate_code.assert_not_called()
        self.database.store_database.assert_not_called()
        self.command.assert_not_called()
        self.relay.assert_not_called()

    def test_request_write_failure_restores_every_previous_pending_migration(self) -> None:
        """Roll back pending fields for all selected contacts if persistence fails."""
        bob = self.add_contact(create_contact('Bob', profile_pub_key=self.source))
        self.contact.set_migration(self.target, self.rx_code)
        self.database.store_database.side_effect = OSError('migration write failed')
        record = MigrationRequestRecord(self.source, self.target, (self.contact.onion_pub_key, bob.onion_pub_key))
        with self.assertRaisesRegex(OSError, 'migration write failed'):
            self.backend.send_migration_request(record)
        self.assertEqual(self.contact.profile_pub_key_migration, self.target)
        self.assertEqual(self.contact.migration_confirmation_code, self.rx_code)
        self.assertIsNone(bob.profile_pub_key_migration)
        self.assertIsNone(bob.migration_confirmation_code)
        self.relay.assert_not_called()

    def test_pending_lookup_and_resend_reject_unknown_contacts_and_deleted_destination(self) -> None:
        """Keep stale pending records from announcing a removed destination profile."""
        self.assertIsNone(self.backend.get_pending_migration('Unknown'))
        self.assertIsNone(self.backend.get_pending_migration('Alice'))
        with self.assertRaisesRegex(ValidationError, 'no pending migration'):
            self.backend.resend_migration_request('Alice')
        self.contact.set_migration(self.target, self.code)
        with patch.object(self.backend.profiles, 'get_profile', side_effect=KeyError('removed')):
            with self.assertRaisesRegex(ValidationError, 'destination profile no longer exists'):
                self.backend.resend_migration_request('Alice')
        self.relay.assert_not_called()

    def test_relay_confirmation_queues_receiver_before_hiding_and_resends_same_code(self) -> None:
        """Keep both profiles unchanged until the second confirmation is accepted."""
        self.contact.set_migration(self.target, self.code)
        self.assertFalse(self.backend.begin_contact_migration(self.source, self.contact.onion_pub_key, 'fff'))
        self.assertIsNone(self.contact.receiver_migration_code)
        self.database.store_database.assert_not_called()
        self.command.assert_not_called()
        self.relay.assert_not_called()
        self.generate_code.side_effect = None
        self.generate_code.return_value = int.from_bytes(self.rx_code.raw_bytes)
        order = Mock()
        order.attach_mock(self.command, 'receiver')
        order.attach_mock(self.relay, 'relay')

        self.assertTrue(self.backend.begin_contact_migration(self.source, self.contact.onion_pub_key, self.code.hr_code))
        self.assertTrue(self.backend.awaits_receiver_migration_code(self.source, self.contact.onion_pub_key))
        self.assertFalse(self.backend.awaits_receiver_migration_code(self.target, self.contact.onion_pub_key))
        self.backend.resend_contact_migration(self.source, self.contact.onion_pub_key)
        with self.assertRaisesRegex(ValidationError, 'Relay confirmation is complete'):
            self.backend.begin_contact_migration(self.source, self.contact.onion_pub_key, self.code.hr_code)

        expected = self.source.serialize() + self.target.serialize() + self.contact.onion_pub_key.serialize() + self.rx_code.raw_bytes
        for call in self.command.call_args_list:
            self.assertEqual(call.args[2], SerializedCommand(RxCommand.MIGRATE_CONTACT, expected))
        self.assertEqual(self.generate_code.call_count, 1)
        self.assertEqual([call[0] for call in order.mock_calls], ['receiver', 'relay'] * 2)
        for call in self.relay.call_args_list:
            hide = call.args[1]
            self.assertIsInstance(hide, DatagramHideMigrationCCode)
            self.assertEqual((hide.profile_pub_key, hide.contact_pub_key), (self.source, self.contact.onion_pub_key))
        self.assertEqual(self.contact.profile_pub_key, self.source)
        self.assertEqual(self.contact.profile_pub_key_migration, self.target)
        self.assertEqual(self.contact.migration_confirmation_code, self.code)

    def test_receiver_stage_requires_pending_contact_and_prior_relay_confirmation(self) -> None:
        """Reject missing migration state before Receiver commands or Relay closures."""
        with self.assertRaisesRegex(ValidationError, 'no longer belongs'):
            self.backend._pending_migration_contact(self.source, nick_to_contact_pub_key('Unknown'))
        for action in (lambda: self.backend._pending_migration_contact(self.source, self.contact.onion_pub_key),
                       lambda: self.backend._validate_contact_migration(self.contact),
                       lambda: self.backend._queue_contact_migration(self.contact)):
            with self.assertRaisesRegex(ValidationError, 'no pending migration'):
                action()
        with self.assertRaisesRegex(ValidationError, 'no pending migration'):
            self.backend.resend_contact_migration(self.source, self.contact.onion_pub_key)
        with self.assertRaisesRegex(ValidationError, 'no pending migration'):
            self.backend.complete_contact_migration(self.source, self.contact.onion_pub_key, self.rx_code.hr_code)
        self.command.assert_not_called()
        self.relay.assert_not_called()

    def test_resend_and_completion_require_relay_confirmation_first(self) -> None:
        """Keep a pending contact at the Relay stage until a Receiver code has been saved."""
        self.contact.set_migration(self.target, self.code)
        contact_key = self.contact.onion_pub_key

        with self.assertRaisesRegex(ValidationError, 'Confirm the migration with Relay first'):
            self.backend.resend_contact_migration(self.source, contact_key)
        with self.assertRaisesRegex(ValidationError, 'Confirm the migration with Relay first'):
            self.backend.complete_contact_migration(self.source, contact_key, self.rx_code.hr_code)

        self.assertIs(self.contacts.get_contact_by_pub_key(contact_key, self.source), self.contact)
        self.assertFalse(self.contacts.has_onion_pub_key(contact_key, self.target))
        self.assertEqual(self.contact.profile_pub_key_migration, self.target)
        self.assertEqual(self.contact.migration_confirmation_code, self.code)
        self.assertIsNone(self.contact.receiver_migration_code)
        self.database.store_database.assert_not_called()
        self.command.assert_not_called()
        self.relay.assert_not_called()

    def test_validation_rejects_missing_profile_contact_collision_full_profile_and_source_groups(self) -> None:
        """Keep moves from orphaning group members or replacing destination contacts."""
        self.contact.set_migration(self.target, self.code)
        with patch.object(self.backend.profiles, 'get_profile', side_effect=KeyError('removed')):
            with self.assertRaisesRegex(ValidationError, 'destination profile no longer exists'):
                self.backend._validate_contact_migration(self.contact)

        contacts: ContactList = self.backend.contact_list
        with patch.object(contacts, 'has_onion_pub_key', return_value=True):
            with self.assertRaisesRegex(ValidationError, 'already contains this contact'):
                self.backend._validate_contact_migration(self.contact)
        with patch.object(contacts, 'get_contacts_for_profile', return_value=[self.contact] * 4):
            with self.assertRaisesRegex(ValidationError, 'no room for this contact'):
                self.backend._validate_contact_migration(self.contact)
        self.backend.group_list.get_groups_for_profile.return_value = [SimpleNamespace(members=[self.contact])]
        with self.assertRaisesRegex(ValidationError, 'old-profile groups'):
            self.backend._validate_contact_migration(self.contact)
        self.assertEqual(self.contact.profile_pub_key, self.source)

    def test_validation_rejects_missing_colliding_and_full_destination_keysets(self) -> None:
        """Validate key ownership and capacity independently of contact database capacity."""
        self.contact.set_migration(self.target, self.code)
        for routes, message in ((set(), 'Complete the key exchange'),
                                 ({(self.source, self.contact.onion_pub_key), (self.target, self.contact.onion_pub_key)},
                                  'already contains this contact keyset')):
            with self.subTest(message=message):
                self.key_routes = routes
                with self.assertRaisesRegex(ValidationError, message):
                    self.backend._validate_contact_migration(self.contact)
        self.key_routes = {(self.source, self.contact.onion_pub_key)}
        self.keys.get_keysets_for_profile.return_value = [object()] * 4
        with self.assertRaisesRegex(ValidationError, 'no room for this contact keyset'):
            self.backend._validate_contact_migration(self.contact)

    def test_receiver_confirmation_promotes_contact_then_clears_codes_and_relay_response(self) -> None:
        """Move keys and contact ownership only after the correct Receiver code."""
        self.prepare_receiver_confirmation()
        self.assertFalse(self.backend.complete_contact_migration(self.source, self.contact.onion_pub_key, 'fff'))
        self.assertEqual(self.contact.profile_pub_key, self.source)
        self.command.assert_not_called()
        self.relay.assert_not_called()
        with patch.object(ProfileManagementBackend, '_queue_relay_profile_snapshot') as snapshot:
            self.assertTrue(self.backend.complete_contact_migration(self.source, self.contact.onion_pub_key, self.rx_code.hr_code))
        self.keys.migrate_contact.assert_called_once_with(self.source, self.target, self.contact.onion_pub_key)
        snapshot.assert_called_once_with()
        self.assert_completed_migration()

    def test_completion_uses_live_sender_and_waits_for_persisted_key_snapshot(self) -> None:
        """Queue migration to the ratchet-owning process and synchronize before promotion."""
        self.prepare_receiver_confirmation()
        sender = Mock()
        sender.name = 'sender'
        sender.is_alive.return_value = True
        self.backend.process_list = [sender]
        self.backend.complete_contact_migration(self.source, self.contact.onion_pub_key, self.rx_code.hr_code)
        self.assertEqual(self.backend.queues.key_store_mgmt.get_nowait(),
                         (KeyDBMgmt.MIGRATE_CONTACT, self.source, self.target, self.contact.onion_pub_key))
        self.assertEqual(self.synchronize.call_count, 2)
        self.keys.migrate_contact.assert_not_called()
        self.assert_completed_migration()

    def test_completion_recovers_after_keys_already_moved(self) -> None:
        """Finish a contact write retry without migrating the installed destination keys again."""
        self.prepare_receiver_confirmation()
        self.key_routes = {(self.target, self.contact.onion_pub_key)}
        self.backend.complete_contact_migration(self.source, self.contact.onion_pub_key, self.rx_code.hr_code)
        self.keys.migrate_contact.assert_not_called()
        self.assert_completed_migration()

    def test_completion_storage_failure_keeps_pending_code_and_relay_response_open(self) -> None:
        """Retain recoverable migration state when the contact database write fails."""
        self.prepare_receiver_confirmation()
        self.database.store_database.side_effect = OSError('contact write failed')
        with self.assertRaisesRegex(OSError, 'contact write failed'):
            self.backend.complete_contact_migration(self.source, self.contact.onion_pub_key, self.rx_code.hr_code)
        self.assertEqual(self.contact.profile_pub_key, self.source)
        self.assertEqual(self.contact.profile_pub_key_migration, self.target)
        self.assertEqual(self.contact.receiver_migration_code, self.rx_code)
        self.command.assert_not_called()
        self.relay.assert_not_called()

    def test_address_change_typing_feedback_is_scoped_and_rejects_missing_profile(self) -> None:
        """Queue replacement-account input only under an existing local profile."""
        self.backend.queue_address_change_input(self.source, 'abc234')
        datagram = self.relay.call_args.args[1]
        self.assertEqual((datagram.profile_pub_key, datagram.partial_address), (self.source, b'abc234'))
        with patch.object(self.backend.profiles, 'get_profile', side_effect=KeyError('removed')):
            with self.assertRaisesRegex(ValidationError, 'Profile no longer exists'):
                self.backend.queue_address_change_input(self.source, 'abc234')
        self.relay.assert_called_once()

    def test_profile_deletion_rejects_a_pending_migration_target_before_mutation(self) -> None:
        """Preserve destination profiles referenced by contacts still owned by the source."""
        self.contact.set_migration(self.target, self.code)
        with self.assertRaisesRegex(RuntimeError, 'migrations targeting this profile'):
            self.backend.delete_empty_profile(self.target.public_bytes_raw.hex())
        self.assertIn(self.target, self.backend.profiles.profile_pub_keys())
        self.database.store_database.assert_not_called()
        self.command.assert_not_called()
        self.relay.assert_not_called()


class TestProfileManagementBackend(unittest.TestCase):
    """Test profile creation, deletion, scheduling, and KeyStore coordination."""

    def test_list_create_rename_and_select_profiles(self) -> None:
        """Persist profile creation and queue exact incremental Receiver state."""
        backend = Backend()
        key_store = Mock()
        with patch.object(ProfileManagementBackend, '_synchronized_key_store', return_value=key_store), \
                patch.object(ProfileManagementBackend, '_update_key_store_profiles') as update_keys, \
                patch.object(ProfileManagementBackend, '_queue_relay_profile_snapshot') as relay_snapshot, \
                patch('src.backend.transmitter.commands.management.manage_profiles.queue_command') as queue:
            displays = backend.list_profiles()
            created  = backend.create_profile('Cypherpunks')
            renamed  = backend.rename_profile(created.profile_pub_key, '4Alice')
            selected = backend.select_profile(created.profile_pub_key)

        self.assertEqual([display.active for display in displays], [True, False])
        self.assertTrue(created.desired_online)
        self.assertEqual(renamed.name, '4Alice')
        self.assertTrue(selected.active)
        self.assertEqual(backend.contact_list.store_contacts.call_count, 1)
        self.assertEqual(backend.group_list.store_groups.call_count, 1)
        update_keys.assert_called_once_with(key_store)
        relay_snapshot.assert_called_once_with()
        self.assertEqual([item.args[2].raw_bytes[:2] for item in queue.call_args_list],
                         [bytes(RxCommand.PROFILE_CREATE), bytes(RxCommand.PROFILE_RENAME),
                          bytes(RxCommand.PROFILE_SELECT)])

    def test_create_without_local_key_skips_receiver_and_marks_confirmed_relay_profile(self) -> None:
        """Mark a newly added profile delivered only when a Relay session exists."""
        backend = Backend()
        backend.local_key_db.has_keyset = False
        backend.profiles.delivered      = True
        with patch.object(ProfileManagementBackend, '_synchronized_key_store', return_value=Mock()), \
                patch.object(ProfileManagementBackend, '_update_key_store_profiles'), \
                patch.object(ProfileManagementBackend, '_queue_relay_profile_snapshot'), \
                patch('src.backend.transmitter.commands.management.manage_profiles.queue_command') as queue:
            created = backend.create_profile('Cypherpunks')
        queue.assert_not_called()
        self.assertEqual(backend.profiles.marked, [OnionPublicKeyProfile.from_onion_address(created.onion_address)])

    def test_rename_select_and_delete_without_local_key_remain_source_local(self) -> None:
        """Skip encrypted incremental commands before Local Key setup is complete."""
        backend = Backend()
        backend.local_key_db.has_keyset = False
        target = backend.profiles.personal
        target_id = target.profile_pub_key.public_bytes_raw.hex()
        with patch.object(ProfileManagementBackend, '_ensure_profile_key_store_empty', return_value=Mock()), \
                patch.object(ProfileManagementBackend, '_update_key_store_profiles'), \
                patch.object(ProfileManagementBackend, '_queue_relay_profile_snapshot'), \
                patch('src.backend.transmitter.commands.management.manage_profiles.queue_command') as queue:
            backend.rename_profile(target_id, '4Bob')
            backend.select_profile(target_id)
            backend.delete_empty_profile(target_id)
        queue.assert_not_called()

    def test_delete_rejects_contacts_or_groups_before_any_mutation(self) -> None:
        """Keep profile state intact until visible owned state has been removed."""
        for blocker in ('contacts', 'groups'):
            backend = Backend()
            target  = backend.profiles.personal
            if blocker == 'contacts':
                backend.contact_list.get_contacts_for_profile.return_value = [object()]
            else:
                backend.group_list.__iter__ = Mock(return_value=iter((SimpleNamespace(profile_pub_key=target.profile_pub_key),)))
            with self.subTest(blocker=blocker), self.assertRaisesRegex(RuntimeError, blocker):
                backend.delete_empty_profile(target.profile_pub_key.public_bytes_raw.hex())
            self.assertIn(target, backend.profiles.items)

    def test_delete_cleans_pending_state_and_queues_profile_removal(self) -> None:
        """Remove profile-owned pending state, resize keys, and replicate deletion."""
        backend = Backend()
        target  = backend.profiles.personal
        backend.pending_keys.get_list_of_pending_keys.return_value = [
            SimpleNamespace(profile_pub_key=target.profile_pub_key, address='Alice'),
            SimpleNamespace(profile_pub_key=backend.profiles.work.profile_pub_key, address='Bob')]
        key_store = Mock()
        with patch.object(ProfileManagementBackend, '_ensure_profile_key_store_empty', return_value=key_store), \
                patch.object(ProfileManagementBackend, '_update_key_store_profiles') as update, \
                patch.object(ProfileManagementBackend, '_queue_relay_profile_snapshot') as snapshot, \
                patch('src.backend.transmitter.commands.management.manage_profiles.queue_command') as queue:
            backend.delete_empty_profile(target.profile_pub_key.public_bytes_raw.hex())
        backend.pending_keys.remove.assert_called_once_with('Alice', target.profile_pub_key)
        self.assertNotIn(target, backend.profiles.items)
        update.assert_called_once_with(key_store)
        snapshot.assert_called_once_with()
        self.assertEqual(queue.call_args.args[2].raw_bytes[:2], bytes(RxCommand.PROFILE_DELETE))

    def test_deletion_impact_counts_every_profile_owned_state(self) -> None:
        """Count contacts, groups, pending exchanges, and cached keysets independently."""
        backend = Backend()
        target  = backend.profiles.personal
        backend.contact_list.get_contacts_for_profile.return_value = [object(), object()]
        backend.group_list.__iter__ = Mock(return_value=iter((SimpleNamespace(profile_pub_key=target.profile_pub_key),)))
        backend.pending_keys.get_list_of_pending_keys.return_value = [SimpleNamespace(profile_pub_key=target.profile_pub_key)]
        key_store = Mock()
        key_store.get_keysets_for_profile.return_value = [object(), object(), object()]
        with patch.object(ProfileManagementBackend, '_synchronized_key_store', return_value=key_store):
            impact = backend.profile_deletion_impact(target.profile_pub_key.public_bytes_raw.hex())
        self.assertEqual(impact, ProfileDeletionImpact(2, 1, 1, 3))

    def test_schedule_validation_precedes_persistence_and_valid_policy_is_relayed(self) -> None:
        """Reject invalid policy fields and store a complete seven-day schedule atomically."""
        backend  = Backend()
        target   = backend.profiles.personal
        target_id = target.profile_pub_key.public_bytes_raw.hex()
        with self.assertRaisesRegex(ValidationError, 'must be boolean'):
            backend.update_profile_schedule(target_id, bring_online_on_login=cast(bool, cast(object, 1)),
                                            timezone_name='UTC', schedule=disabled_weekly_schedule())
        with self.assertRaisesRegex(ValidationError, 'seven weekday'):
            backend.update_profile_schedule(target_id, bring_online_on_login=False,
                                            timezone_name='UTC', schedule=())
        schedule = tuple(ProfileScheduleRow(True, 60, 120) for _ in range(7))
        with patch.object(ProfileManagementBackend, '_queue_relay_profile_snapshot') as snapshot:
            display = backend.update_profile_schedule(target_id, bring_online_on_login=False,
                                                      timezone_name='Europe/Helsinki', schedule=schedule)
        self.assertFalse(display.bring_online_on_login)
        self.assertEqual(display.timezone_name, 'Europe/Helsinki')
        self.assertEqual(display.schedule, schedule)
        self.assertEqual(backend.profiles.stored, 1)
        snapshot.assert_called_once_with()

    def test_online_state_requires_boolean_and_queues_online_or_offline_command(self) -> None:
        """Persist explicit online intent and send a profile-bound Relay command."""
        backend = Backend()
        target  = backend.profiles.personal
        target_id = target.profile_pub_key.public_bytes_raw.hex()
        with self.assertRaisesRegex(ValidationError, 'must be boolean'):
            backend.set_profile_online(target_id, cast(bool, cast(object, 1)))
        with patch('src.backend.transmitter.commands.management.manage_profiles.queue_relay_datagram') as queue:
            online  = backend.set_profile_online(target_id, True)
            offline = backend.set_profile_online(target_id, False)
        self.assertTrue(online.desired_online)
        self.assertFalse(offline.desired_online)
        self.assertIsInstance(queue.call_args_list[0].args[1], DatagramRelayBringProfileOnline)
        self.assertIsInstance(queue.call_args_list[1].args[1], DatagramRelayTakeProfileOffline)

    def test_key_store_cleanup_uses_sender_or_direct_disk_path_and_detects_residue(self) -> None:
        """Delete keysets through their owner process and reject incomplete cleanup."""
        backend = Backend()
        target  = backend.profiles.personal.profile_pub_key
        keyset  = SimpleNamespace(onion_pub_key_contact=create_contact().onion_pub_key,
                                  onion_pub_key_profile=target)
        first   = Mock()
        first.get_keysets_for_profile.return_value = [keyset]
        second  = Mock()
        second.get_keysets_for_profile.return_value = []
        sender  = SimpleNamespace(name='sender', is_alive=lambda: True)
        backend.process_list = [sender]
        with patch.object(ProfileManagementBackend, '_synchronized_key_store', side_effect=[first, second]):
            self.assertIs(backend._ensure_profile_key_store_empty(target), second)  # noqa: SLF001
        self.assertEqual(backend.queues.key_store_mgmt.get_nowait(),
                         (KeyDBMgmt.DELETE_ROW, keyset.onion_pub_key_contact, target))

        backend.process_list = []
        disk = Mock()
        disk.get_keysets_for_profile.side_effect = [[keyset], []]
        with patch.object(ProfileManagementBackend, '_synchronized_key_store', return_value=disk):
            self.assertIs(backend._ensure_profile_key_store_empty(target), disk)  # noqa: SLF001
        disk.remove_keyset.assert_called_once_with(keyset.onion_pub_key_contact, target)

        residue = Mock()
        residue.get_keysets_for_profile.side_effect = [[keyset], [keyset]]
        with patch.object(ProfileManagementBackend, '_synchronized_key_store', return_value=residue), \
                self.assertRaisesRegex(RuntimeError, 'Delete the profile key material'):
            backend._ensure_profile_key_store_empty(target)  # noqa: SLF001

    def test_key_store_profile_resize_routes_through_live_sender_or_disk(self) -> None:
        """Update the process-owned store through synchronization and an idle store directly."""
        backend   = Backend()
        key_store = Mock()
        sender    = SimpleNamespace(name='sender', is_alive=lambda: True)
        backend.process_list = [sender]
        with patch.object(ProfileManagementBackend, '_synchronized_key_store') as synchronize:
            backend._update_key_store_profiles(key_store)  # noqa: SLF001
        queued = backend.queues.key_store_mgmt.get_nowait()
        self.assertEqual(queued, (KeyDBMgmt.UPDATE_PROFILES, backend.profiles.profile_pub_keys()))
        synchronize.assert_called_once_with()

        backend.process_list = []
        backend._update_key_store_profiles(key_store)  # noqa: SLF001
        key_store.update_profiles.assert_called_once_with(backend.profiles.profile_pub_keys())

    def test_synchronized_key_store_handles_acknowledgment_failures(self) -> None:
        """Accept only the exact sender acknowledgment before opening a disk view."""
        backend = Backend()
        marker  = Mock()
        with patch('src.backend.transmitter.commands.management.manage_profiles.KeyStore', return_value=marker) as store:
            self.assertIs(backend._synchronized_key_store(), marker)  # noqa: SLF001
        store.assert_called_once_with(backend.master_key, backend.settings, backend.onion_service.profiles)

        backend.process_list = [SimpleNamespace(name='sender', is_alive=lambda: True)]
        backend.queues.key_mgmt_ack = Mock()
        with patch('src.backend.transmitter.commands.management.manage_profiles.time.monotonic',
                   side_effect=[0.0, 6.0]), self.assertRaisesRegex(RuntimeError, 'Timed out'):
            backend._synchronized_key_store()  # noqa: SLF001
        backend.queues.key_mgmt_ack.get.assert_not_called()

        for acknowledgment, message in [((KeyDBMgmt.UPDATE_PROFILES,), 'unexpected'),
                                        (None, 'Timed out')]:
            backend.queues.key_mgmt_ack = Mock()
            if acknowledgment is None:
                backend.queues.key_mgmt_ack.get.side_effect = Empty
            else:
                backend.queues.key_mgmt_ack.get.return_value = acknowledgment
            with self.subTest(acknowledgment=acknowledgment), \
                    patch('src.backend.transmitter.commands.management.manage_profiles.KeyStore', return_value=marker), \
                    self.assertRaisesRegex(RuntimeError, message):
                backend._synchronized_key_store()  # noqa: SLF001

        backend.queues.key_mgmt_ack = Queue()
        backend.queues.key_mgmt_ack.put((KeyDBMgmt.CONFIRM_SYNC,))
        with patch('src.backend.transmitter.commands.management.manage_profiles.KeyStore', return_value=marker) as store:
            self.assertIs(backend._synchronized_key_store(), marker)  # noqa: SLF001
        store.assert_called_once_with(backend.master_key, backend.settings, backend.onion_service.profiles,
                                      recover_pending_write=False)

    def test_relay_snapshot_is_skipped_until_delivery_then_queues_current_state(self) -> None:
        """Wait for confirmation before replaying the saved setup state."""
        backend = Backend()
        with patch('src.backend.transmitter.commands.management.manage_profiles.queue_relay_datagram') as queue:
            backend._queue_relay_profile_snapshot()  # noqa: SLF001
            queue.assert_not_called()
            backend.profiles.delivered = True
            backend._queue_relay_profile_snapshot()  # noqa: SLF001
        self.assertEqual(queue.call_count, 1)
        self.assertEqual(len(queue.call_args.args[1].profiles), 2)
        self.assertTrue(all(record.buffer_key is backend.onion_service.buffer_key
                            for record in queue.call_args.args[1].profiles))


if __name__ == '__main__':
    unittest.main()
