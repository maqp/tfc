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

from dataclasses import replace
from typing import Any, Callable, cast

from src.backend.relay.profile_registry import RelayProfileRegistry, RelayProfileRuntimeRecord
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import ValidationError
from src.common.statics import FieldLength
from src.common.types_custom import BoolAllowContactRequests, IntPortNumberFlask
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key


def setup_record(nick: str,
                 *,
                 pending: tuple[Any, ...] = (),
                 existing: tuple[Any, ...] = (),
                 ) -> RelayProfileSetupRecord:
    """Create a deterministic validated Relay profile record."""
    return RelayProfileSetupRecord(
        onion_private_key=OnionServicePrivateKey(nick_to_key(nick)),
        buffer_key=BufferKey(nick_to_key(f'{nick}-buffer')),
        confirmation_code=ConfirmationCode(nick_to_key(f'{nick}-code')[:FieldLength.CONFIRM_CODE]),
        desired_online=True,
        pending_contacts=pending,
        existing_contacts=existing)


def snapshot(*records: RelayProfileSetupRecord,
             allow_requests: bool = False) -> DatagramRelaySetupProfiles:
    """Create a typed atomic registry snapshot."""
    return DatagramRelaySetupProfiles(profiles=records,
                                      allow_contact_requests=BoolAllowContactRequests(allow_requests))


class TestRelayProfileRuntimeRecord(unittest.TestCase):
    """Test Relay-safe property projections from one validated setup record."""

    def test_properties_preserve_credentials_contacts_and_typed_profile_identity(self) -> None:
        """Expose the full account address, role-specific ID, key, and immutable contact partitions."""
        pending = nick_to_contact_pub_key('Pending')
        existing = nick_to_contact_pub_key('Existing')
        setup = setup_record('Work', pending=(pending,), existing=(existing,))
        record = RelayProfileRuntimeRecord(setup, IntPortNumberFlask(18080))

        self.assertEqual(record.onion_address, setup.onion_address)
        self.assertEqual(record.profile_pub_key, setup.profile_pub_key)
        self.assertIs(record.buffer_key, setup.buffer_key)
        self.assertEqual(record.pending_contacts, frozenset({pending}))
        self.assertEqual(record.existing_contacts, frozenset({existing}))


class TestRelayProfileRegistry(unittest.TestCase):
    """Test atomic snapshots, scoped contacts, and stable route ordering."""

    def test_snapshot_maps_profiles_to_distinct_ports_and_preserves_order(self) -> None:
        """Allocate one port per new profile and retain authoritative snapshot order."""
        first, second = setup_record('First'), setup_record('Second')
        ports = iter((18081, 18082))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))

        registry.apply_snapshot(snapshot(first, second, allow_requests=True))

        self.assertEqual(len(registry), 2)
        self.assertEqual([record.setup for record in registry.records()], [first, second])
        self.assertEqual([record.target_port for record in registry.records()], [18081, 18082])
        self.assertTrue(registry.allow_contact_requests)
        self.assertIs(registry.get(first.onion_address).setup, first)

    def test_refresh_reuses_existing_ports_and_allocates_only_new_profiles(self) -> None:
        """Keep endpoint bindings stable while replacing setup data and adding a profile."""
        first = setup_record('First')
        second = setup_record('Second')
        allocations = iter((18081, 18082))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(next(allocations)))
        registry.apply_snapshot(snapshot(first))
        refreshed = replace(first, generation=1)

        registry.apply_snapshot(snapshot(refreshed, second))

        self.assertEqual(registry.get(first.onion_address).target_port, 18081)
        self.assertEqual(registry.get(first.onion_address).setup.generation, 1)
        self.assertEqual(registry.get(second.onion_address).target_port, 18082)

    def test_empty_snapshot_clears_records_and_updates_request_policy(self) -> None:
        """Replace all live state, including the global contact-request flag."""
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(setup_record('First'), allow_requests=True))

        registry.apply_snapshot(snapshot())

        self.assertEqual(registry.records(), ())
        self.assertEqual(len(registry), 0)
        self.assertFalse(registry.allow_contact_requests)

    def test_restore_records_reinstates_saved_profiles_credentials_and_request_policy(self) -> None:
        """Restore prior runtime objects and discard replacement state after failed activation."""
        contact = nick_to_contact_pub_key('Alice')
        first   = setup_record('First', pending=(contact,))
        second  = setup_record('Second', existing=(contact,))
        for allow_requests in (False, True):
            with self.subTest(allow_requests=allow_requests):
                ports    = iter((18081, 18082, 18083))
                registry = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))
                registry.apply_snapshot(snapshot(first, second, allow_requests=allow_requests))
                registry.set_contact_blocked(first.profile_pub_key, contact, blocked=True)
                saved_records = registry.records()
                saved_routes  = registry.client_routes()

                replacement = setup_record('Replacement')
                registry.apply_snapshot(snapshot(replacement, allow_requests=not allow_requests))
                registry.restore_records(saved_records, allow_requests)

                self.assertEqual(registry.records(), saved_records)
                self.assertEqual(registry.client_routes(), saved_routes)
                self.assertEqual(registry.allow_contact_requests, allow_requests)
                self.assertEqual(registry.get(first.onion_address).blocked_contacts, frozenset({contact}))
                self.assertEqual([record.target_port for record in registry.records()], [18081, 18082])
                for record in saved_records:
                    restored = registry.get(record.onion_address)
                    self.assertIs(restored, record)
                    self.assertIs(restored.url_token_private_key, record.url_token_private_key)
                    self.assertIs(restored.buffer_key, record.buffer_key)
                with self.assertRaises(KeyError):
                    registry.get(replacement.onion_address)

    def test_invalid_snapshot_type_is_rejected_without_mutation(self) -> None:
        """Require the validated datagram boundary before accessing profile fields."""
        original = setup_record('First')
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(original, allow_requests=True))

        with self.assertRaisesRegex(ValidationError, 'received an invalid snapshot'):
            registry.apply_snapshot(cast(DatagramRelaySetupProfiles, object()))

        self.assertEqual(registry.records()[0].setup, original)
        self.assertTrue(registry.allow_contact_requests)

    def test_duplicate_allocated_port_rejects_replacement_atomically(self) -> None:
        """Leave prior records and policy intact when a new snapshot reuses a target port."""
        original = setup_record('Original')
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(original))
        original_records = registry.records()
        new_one, new_two = setup_record('New one'), setup_record('New two')

        with self.assertRaisesRegex(ValidationError, 'allocated a duplicate target port'):
            registry.apply_snapshot(snapshot(new_one, new_two, allow_requests=True))

        self.assertEqual(registry.records(), original_records)
        self.assertFalse(registry.allow_contact_requests)

    def test_invalid_allocated_ports_are_rejected_without_partial_state(self) -> None:
        """Reject foreign, boolean, and out-of-range allocator values."""
        for port in ('18080', True, 0, 65536):
            with self.subTest(port=port):
                allocator = cast(Callable[[], IntPortNumberFlask], cast(object, lambda: port))
                registry = RelayProfileRegistry(allocator)
                with self.assertRaisesRegex(ValidationError, 'allocated an invalid target port'):
                    registry.apply_snapshot(snapshot(setup_record('First')))
                self.assertEqual(registry.records(), ())
                self.assertFalse(registry.allow_contact_requests)

    def test_profile_lookup_requires_correct_role_and_known_address(self) -> None:
        """Reject contact keys and unknown profile identities without implicit coercion."""
        setup = setup_record('First')
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(setup))

        self.assertEqual(registry.get_by_profile_id(setup.profile_pub_key).setup, setup)
        with self.assertRaisesRegex(ValidationError, 'requires OnionPublicKeyProfile'):
            registry.get_by_profile_id(cast(OnionPublicKeyProfile, cast(object, nick_to_contact_pub_key('First'))))
        with self.assertRaisesRegex(ValidationError, 'referenced an unknown address'):
            registry.get_by_profile_id(nick_to_profile_pub_key('Unknown'))

    def test_contact_addition_moves_identity_between_sorted_partitions(self) -> None:
        """Keep one occurrence while promoting or demoting a profile-scoped contact."""
        alpha = nick_to_contact_pub_key('Alpha')
        zulu = nick_to_contact_pub_key('Zulu')
        setup = setup_record('First', existing=(zulu,))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(setup))

        registry.add_contact(setup.profile_pub_key, alpha, pending=True)
        registry.add_contact(setup.profile_pub_key, zulu, pending=True)
        pending = registry.get(setup.onion_address).setup.pending_contacts
        self.assertEqual(pending, tuple(sorted((alpha, zulu), key=lambda item: item.public_bytes_raw)))
        self.assertEqual(registry.get(setup.onion_address).setup.existing_contacts, ())

        registry.add_contact(setup.profile_pub_key, alpha, pending=False)
        record = registry.get(setup.onion_address)
        self.assertEqual(record.setup.pending_contacts, (zulu,))
        self.assertEqual(record.setup.existing_contacts, (alpha,))

    def test_contact_removal_handles_pending_existing_and_absent_identity(self) -> None:
        """Remove from either partition without changing unrelated contacts."""
        pending = nick_to_contact_pub_key('Pending')
        existing = nick_to_contact_pub_key('Existing')
        absent = nick_to_contact_pub_key('Absent')
        setup = setup_record('First', pending=(pending,), existing=(existing,))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(setup))

        registry.remove_contact(setup.profile_pub_key, pending)
        registry.remove_contact(setup.profile_pub_key, absent)
        self.assertEqual(registry.get(setup.onion_address).setup.pending_contacts, ())
        self.assertEqual(registry.get(setup.onion_address).setup.existing_contacts, (existing,))
        registry.remove_contact(setup.profile_pub_key, existing)
        self.assertEqual(registry.get(setup.onion_address).existing_contacts, frozenset())

    def test_client_routes_are_profile_scoped_sorted_and_filterable(self) -> None:
        """Keep matching contacts separate by profile and filter by online state."""
        shared = nick_to_contact_pub_key('Shared')
        other = nick_to_contact_pub_key('Other')
        first = setup_record('First', pending=(shared,), existing=(other,))
        second = setup_record('Second', existing=(shared,))
        ports = iter((18081, 18082))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))
        registry.apply_snapshot(snapshot(first, second))
        first_profile, second_profile = (record.profile_pub_key for record in registry.records())
        first_all = sorted((shared, other), key=lambda item: item.public_bytes_raw)

        self.assertEqual(registry.client_routes(),
                         tuple((first_profile, contact) for contact in first_all)
                         + ((second_profile, shared),))
        self.assertEqual(registry.client_routes(pending=True), ((first_profile, shared),))
        self.assertEqual(registry.client_routes(pending=False),
                         ((first_profile, other), (second_profile, shared)))

    def test_blocking_pending_and_existing_contacts_is_profile_scoped_and_repeatable(self) -> None:
        """Change either contact partition without affecting another profile's state."""
        pending  = nick_to_contact_pub_key('Pending')
        existing = nick_to_contact_pub_key('Existing')
        first    = setup_record('First', pending=(pending,), existing=(existing,))
        second   = setup_record('Second', pending=(pending,), existing=(existing,))
        ports    = iter((18081, 18082))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))
        registry.apply_snapshot(snapshot(first, second))
        original_routes = registry.client_routes()
        untouched       = registry.get(second.onion_address)

        for contact in (pending, existing):
            for blocked in (True, True, False, False):
                with self.subTest(contact=contact, blocked=blocked):
                    registry.set_contact_blocked(first.profile_pub_key, contact, blocked=blocked)
                    record = registry.get(first.onion_address)
                    self.assertEqual(record.blocked_contacts, frozenset({contact}) if blocked else frozenset())
                    self.assertIs(record.setup, first)
                    self.assertEqual(record.target_port, 18081)
                    self.assertIs(registry.get(second.onion_address), untouched)
                    self.assertEqual(registry.client_routes(), original_routes)

    def test_unknown_blocking_route_is_rejected_without_mutation(self) -> None:
        """Reject absent contacts and profiles for both block and unblock commands."""
        contact  = nick_to_contact_pub_key('Alice')
        setup    = setup_record('First', existing=(contact,))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(setup, allow_requests=True))
        original = registry.records()

        for profile, target, message in (
                (setup.profile_pub_key, nick_to_contact_pub_key('Missing'), 'unknown contact'),
                (nick_to_profile_pub_key('Missing'), contact, 'unknown address')):
            for blocked in (True, False):
                with self.subTest(profile=profile, blocked=blocked):
                    with self.assertRaisesRegex(ValidationError, message):
                        registry.set_contact_blocked(profile, target, blocked=blocked)
                    self.assertEqual(registry.records(), original)
                    self.assertTrue(registry.allow_contact_requests)

    def test_snapshot_retains_only_current_blocks_and_removal_clears_blocking(self) -> None:
        """Preserve live blocks across refresh and clear them when contacts are removed."""
        retained = nick_to_contact_pub_key('Retained')
        removed  = nick_to_contact_pub_key('Removed')
        setup    = setup_record('First', pending=(retained,), existing=(removed,))
        registry = RelayProfileRegistry(lambda: IntPortNumberFlask(18081))
        registry.apply_snapshot(snapshot(setup))
        registry.set_contact_blocked(setup.profile_pub_key, retained, blocked=True)
        registry.set_contact_blocked(setup.profile_pub_key, removed, blocked=True)

        refreshed = replace(setup, pending_contacts=(), existing_contacts=(retained,), generation=1)
        registry.apply_snapshot(snapshot(refreshed))
        record = registry.get(setup.onion_address)
        self.assertEqual(record.blocked_contacts, frozenset({retained}))
        self.assertIs(record.setup, refreshed)
        self.assertEqual(record.target_port, 18081)

        registry.remove_contact(setup.profile_pub_key, retained)
        self.assertEqual(registry.get(setup.onion_address).blocked_contacts, frozenset())
        registry.add_contact(setup.profile_pub_key, retained, pending=False)
        self.assertEqual(registry.get(setup.onion_address).blocked_contacts, frozenset())
        self.assertEqual(registry.get(setup.onion_address).existing_contacts, frozenset({retained}))
