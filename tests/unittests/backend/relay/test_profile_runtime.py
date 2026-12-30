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

import queue
import unittest

from dataclasses import replace
from datetime import datetime, timezone
from multiprocessing import Process
from typing import Any, cast, Optional as O
from unittest import mock

import stem

from src.backend.relay.onion_service_manager import MultiOnionServiceManager, OnionServiceState, OnionServiceStatus
from src.backend.relay.process_onion_service import ProfileTokenSender
from src.backend.relay.profile_registry import RelayProfileRegistry, RelayProfileRuntimeRecord
# noinspection PyProtectedMember
from src.backend.relay.profile_runtime import (
    ProcessFactory as ProfileProcessFactory,
    _deactivate_profile,
    _publish_profile_maps,
    _publish_profile_runtime,
    _queue_profile_catalog,
    _reconcile_profile_contacts,
    _remove_profile_databases,
    activate_profile_snapshot,
    apply_profile_policy_to_snapshot,
    profile_status_generation,
    queue_profile_client_state,
    reconcile_profile_snapshot,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.profile_policy import ProfileOnlinePolicy
from src.common.exceptions import ValidationError
from src.common.queues import RelayQueue
from src.common.statics import DBName, FieldLength, ProgramID, QueueSignal
from src.common.types_custom import BoolAllowContactRequests, IntPortNumberFlask, IntPortNumberTor
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord
from tests.factories import nick_to_contact_pub_key, nick_to_key


NOW = datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc)


def setup_record(nick        : str,
                 *,
                 online      : bool            = True,
                 generation  : int             = 1,
                 pending     : tuple[Any, ...] = (),
                 existing    : tuple[Any, ...] = (),
                 buffer_nick : O[str]          = None,
                 ) -> RelayProfileSetupRecord:
    """Create one deterministic, validated Relay profile setup record."""
    return RelayProfileSetupRecord(onion_private_key = OnionServicePrivateKey(nick_to_key(nick)),
                                   buffer_key        = BufferKey(nick_to_key(buffer_nick or f'{nick}-buffer')),
                                   confirmation_code = ConfirmationCode(nick_to_key(f'{nick}-code')[:FieldLength.CONFIRM_CODE]),
                                   desired_online    = online,
                                   pending_contacts  = pending,
                                   existing_contacts = existing,
                                   generation        = generation)


def snapshot(*records               : RelayProfileSetupRecord,
             allow_contact_requests : bool = True
             ) -> DatagramRelaySetupProfiles:
    """Create a typed profile snapshot."""
    return DatagramRelaySetupProfiles(profiles=records,
                                      allow_contact_requests=BoolAllowContactRequests(allow_contact_requests))


def registry_with(*records: RelayProfileSetupRecord) -> RelayProfileRegistry:
    """Create a registry with deterministic distinct target ports."""
    ports    = iter(range(18080, 18120))
    registry = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))

    registry.apply_snapshot(snapshot(*records))
    return registry


def relay_queues() -> RelayQueue:
    """Create Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def service_status(record     : RelayProfileRuntimeRecord,
                   state      : OnionServiceState,
                   generation : int
                   ) -> OnionServiceStatus:
    """Create the manager status corresponding to a runtime record."""
    return OnionServiceStatus(record.onion_address, record.target_port, state, generation)


class FakeProcess:
    """Record worker start, termination, and join calls."""

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs     = kwargs
        self.started    = False
        self.alive      = True
        self.terminated = False
        self.joined: list[O[float]] = []

    def start(self) -> None:
        """Record process start."""
        self.started = True

    def is_alive(self) -> bool:
        """Return configured liveness."""
        return self.alive

    def terminate(self) -> None:
        """Record forced termination."""
        self.terminated = True

    def join(self, timeout: O[float] = None) -> None:
        """Record the bounded join."""
        self.joined.append(timeout)


class ProcessFactory:
    """Callable process factory retaining every created process."""

    def __init__(self) -> None:
        self.processes: list[FakeProcess] = []

    def __call__(self, **kwargs: Any) -> FakeProcess:
        """Create and retain a fake process."""
        process = FakeProcess(**kwargs)
        self.processes.append(process)
        return process


class TestProfilePolicy(unittest.TestCase):
    """Test generation composition and Relay-owned policy application."""

    def test_status_generation_places_publication_after_snapshot(self) -> None:
        """Add the service publication generation to the trusted setup generation."""
        record = registry_with(setup_record('Alice', generation=7)).records()[0]
        self.assertEqual(profile_status_generation(record, 3), 10)

    def test_policy_evaluation_replaces_only_effective_online_state(self) -> None:
        """Evaluate normal refresh policy and preserve snapshot metadata."""
        source = snapshot(setup_record('Alice'), setup_record('Bob', online=False))
        policy = mock.Mock(spec=ProfileOnlinePolicy)
        policy.desired_state.side_effect = [False, True]

        effective = apply_profile_policy_to_snapshot(source, policy, NOW)

        policy.evaluate.assert_called_once_with(source.profiles, NOW)
        policy.begin_session.assert_not_called()
        self.assertEqual([item.desired_online for item in effective.profiles], [False, True])
        self.assertEqual(effective.allow_contact_requests, source.allow_contact_requests)
        self.assertEqual(effective.timestamp, source.timestamp)

    def test_login_policy_uses_current_utc_time(self) -> None:
        """Begin a session with one generated UTC timestamp when none is supplied."""
        source = snapshot(setup_record('Alice'))
        policy = mock.Mock(spec=ProfileOnlinePolicy)
        policy.desired_state.return_value = True
        with mock.patch('src.backend.relay.profile_runtime.datetime') as dt:
            dt.now.return_value = NOW
            apply_profile_policy_to_snapshot(source, policy, login=True)

        dt.now.assert_called_once_with(timezone.utc)
        policy.begin_session.assert_called_once_with(source.profiles, NOW)
        policy.evaluate.assert_not_called()


class TestProfileActivation(unittest.TestCase):
    """Test all-or-nothing profile endpoint activation."""

    def setUp(self) -> None:
        """Create common activation dependencies."""
        self.queues  = relay_queues()
        self.manager = mock.Mock(spec=MultiOnionServiceManager)

    def test_empty_snapshot_starts_and_publishes_nothing(self) -> None:
        """Return immediately when the authoritative snapshot has no profiles."""
        registry = registry_with()
        factory  = ProcessFactory()

        result = activate_profile_snapshot(snapshot(), registry, self.manager, self.queues,
                                           IntPortNumberTor(9050), cast(ProfileProcessFactory, cast(object, factory)))

        self.assertEqual(result, ())
        self.assertEqual(factory.processes, [])
        self.manager.register.assert_not_called()

    def test_success_starts_all_endpoints_before_publishing_runtime(self) -> None:
        """Register every endpoint, publish requested services, and then expose state."""
        alice            = setup_record('Alice')
        bob              = setup_record('Bob', online=False)
        ports            = iter([18080, 18081])
        registry         = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))
        factory          = ProcessFactory()
        receiver, sender = mock.Mock(), mock.Mock()

        token_senders: dict[str, Any] = {}

        def manager_status(address: str) -> OnionServiceStatus:
            """Return state derived from the just-applied registry record."""
            record = registry.get(address)
            state  = OnionServiceState.ONLINE if record.setup.desired_online else OnionServiceState.OFFLINE
            return service_status(record, state, 1 if record.setup.desired_online else 0)

        self.manager.bring_online.side_effect = manager_status
        self.manager.status.side_effect = manager_status
        with mock.patch('src.backend.relay.profile_runtime.Pipe', return_value=(receiver, sender)), \
             mock.patch('src.backend.relay.profile_runtime._publish_profile_runtime') as publish, \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_profiles') as gui_profiles, \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_profile_status') as gui_status, \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_tor_status') as tor_status:
            processes = activate_profile_snapshot(snapshot(alice, bob),
                                                  registry,
                                                  self.manager,
                                                  self.queues,
                                                  IntPortNumberTor(9050),
                                                  cast(ProfileProcessFactory, cast(object, factory)),
                                                  token_senders)

        records = registry.records()
        self.assertEqual(processes, tuple(factory.processes))
        self.assertTrue(all(process.started for process in factory.processes))
        self.assertEqual([call.args[0].onion_address for call in self.manager.register.call_args_list],
                         [record.onion_address for record in records])
        self.manager.bring_online.assert_called_once_with(records[0].onion_address)
        self.manager.status.assert_called_once_with(records[1].onion_address)
        self.assertEqual(token_senders, {records[0].onion_address: sender, records[1].onion_address: sender})

        publish.assert_called_once_with(records, self.queues, 9050, test_run=False)
        gui_profiles.assert_called_once()
        self.assertEqual(gui_status.call_count, 2)
        self.assertEqual(tor_status.call_count, 2)

        statuses = [self.queues.from_onion_to_rxp_profile_statuses.get_nowait() for _ in range(2)]
        self.assertEqual([item.is_online for item in statuses], [True, False])

    def test_failure_rolls_back_services_processes_and_token_channels(self) -> None:
        """Hide all partial activation state after endpoint registration fails."""
        alice, bob = setup_record('Alice'), setup_record('Bob')
        ports      = iter([18080, 18081])
        registry   = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))
        factory    = ProcessFactory()
        senders    = [mock.Mock(), mock.Mock()]

        self.manager.register.side_effect   = [None, ValidationError('duplicate')]
        self.manager.unregister.side_effect = ValidationError('already absent')
        with mock.patch('src.backend.relay.profile_runtime.Pipe',
                        side_effect=[(mock.Mock(), senders[0]), (mock.Mock(), senders[1])]):
            with self.assertRaisesRegex(ValidationError, 'duplicate'):
                activate_profile_snapshot(snapshot(alice, bob),
                                          registry,
                                          self.manager,
                                          self.queues,
                                          IntPortNumberTor(9050),
                                          cast(ProfileProcessFactory, cast(object, factory)),
                                          {})

        self.manager.unregister.assert_called_once_with(alice.onion_address)
        self.assertTrue(all(process.terminated      for process in factory.processes))
        self.assertTrue(all(process.joined == [1.0] for process in factory.processes))
        self.assertTrue(all(sender.close.called     for sender  in senders))

    def test_failure_does_not_terminate_process_that_has_already_exited(self) -> None:
        """Join a dead child without issuing an unnecessary terminate."""
        registry      = RelayProfileRegistry(lambda: IntPortNumberFlask(18080))
        process       = FakeProcess()
        process.alive = False

        def factory(**_kwargs: Any) -> FakeProcess:
            """Return one already-exited child process."""
            return process

        self.manager.register.side_effect = OSError('bind failed')

        with self.assertRaisesRegex(OSError, 'bind failed'):
            activate_profile_snapshot(snapshot(setup_record('Alice')),
                                      registry,
                                      self.manager,
                                      self.queues,
                                      IntPortNumberTor(9050),
                                      cast(ProfileProcessFactory, cast(object, factory)))

        self.assertFalse(process.terminated)
        self.assertEqual(process.joined, [1.0])


class TestProfileRuntimePublishing(unittest.TestCase):
    """Test queue projections released after successful activation."""

    def setUp(self) -> None:
        """Create profile records and synchronous queues."""
        self.alice_contact = nick_to_contact_pub_key('Alice contact')
        self.bob_contact   = nick_to_contact_pub_key('Bob contact')
        self.records       = registry_with(setup_record('Alice', pending=(self.alice_contact,), existing=(self.bob_contact,)),
                                           setup_record('Bob', online=False)
                                           ).records()
        self.queues = relay_queues()

    def test_profile_client_updates_queue_sorted_pending_and_existing_contacts(self) -> None:
        """Recreate or pause exact profile-bound contact clients."""
        record = self.records[0]
        queue_profile_client_state(self.queues, record, online=True)
        pending, existing = [self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait() for _ in range(2)]

        assert isinstance(pending, tuple) and len(pending) == 7
        assert isinstance(existing, tuple)
        self.assertEqual((pending[0], pending[2], pending[4], pending[5]),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, True, record.profile_pub_key, record.buffer_key))

        self.assertEqual((existing[0], existing[2]),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, False))

        queue_profile_client_state(self.queues, record, online=False)

        removal = self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait()
        assert isinstance(removal, tuple)
        self.assertEqual(removal[0], QueueSignal.RP_REMOVE_CONTACT_HEADER)
        self.assertEqual(removal[1], sorted((self.alice_contact, self.bob_contact),
                                            key=lambda item: item.public_bytes_raw))

    def test_profile_client_updates_skip_empty_contact_sets(self) -> None:
        """Avoid empty scheduler commands for profiles without contacts."""
        record = self.records[1]
        queue_profile_client_state(self.queues, record, online=True)
        queue_profile_client_state(self.queues, record, online=False)
        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())

    def test_profile_online_state_resumes_and_pauses_migration_confirmation(self) -> None:
        """Start a confirmation-only client with its profile key and retire it on pause."""
        setup  = replace(setup_record('Alice'), migration_contacts=(self.alice_contact,))
        record = registry_with(setup).records()[0]
        queue_profile_client_state(self.queues, record, online=True)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.alice_contact], False,
                          None, record.profile_pub_key, record.buffer_key, True))
        queue_profile_client_state(self.queues, record, online=False)
        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, [self.alice_contact], False, None, record.profile_pub_key, None, False))
        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
        self.assertTrue(self.queues.from_rec_to_crm_contact_list_mgmt.empty())

    def test_new_migration_route_starts_only_when_profile_remains_online(self) -> None:
        """Let the profile's online state change start the confirmation client."""
        for previous_online, current_online in ((True, True), (True, False), (False, True), (False, False)):
            with self.subTest(previous_online=previous_online, current_online=current_online):
                previous = registry_with(setup_record('Alice', online=previous_online)).records()[0]
                current  = replace(previous, setup=replace(previous.setup,
                                                          desired_online=current_online,
                                                          migration_contacts=(self.alice_contact,)))
                with mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update') as gui_update:
                    _reconcile_profile_contacts(previous, current, self.queues)

                if previous_online and current_online:
                    self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                                     (QueueSignal.RP_ADD_CONTACT_HEADER, [self.alice_contact], False,
                                      None, current.profile_pub_key, current.buffer_key, True))
                self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
                self.assertTrue(self.queues.from_rec_to_crm_contact_list_mgmt.empty())
                gui_update.assert_not_called()

    def test_migration_reconciliation_retires_removed_route_and_preserves_promoted_contact(self) -> None:
        """Remove stale confirmation clients while retaining unchanged and promoted identities."""
        removed  = nick_to_contact_pub_key('Removed migration')
        retained = nick_to_contact_pub_key('Retained migration')
        promoted = nick_to_contact_pub_key('Promoted migration')
        setup    = replace(setup_record('Alice'), migration_contacts=(removed, retained, promoted))
        previous = registry_with(setup).records()[0]
        current  = replace(previous, setup=replace(setup, migration_contacts=(retained,), existing_contacts=(promoted,)))

        with mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update') as gui_update:
            _reconcile_profile_contacts(previous, current, self.queues)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, [removed], False, None, current.profile_pub_key, None, False))
        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [promoted], False,
                          None, current.profile_pub_key, current.buffer_key, False))
        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
        self.assertEqual(self.queues.from_rec_to_crm_contact_list_mgmt.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [promoted], current.profile_pub_key))
        self.assertTrue(self.queues.from_rec_to_crm_contact_list_mgmt.empty())
        gui_update.assert_called_once_with(self.queues, current.onion_address,
                                           QueueSignal.RP_ADD_CONTACT_HEADER, promoted.onion_address)

    def test_profile_maps_catalog_and_runtime_publish_exact_typed_state(self) -> None:
        """Release profile maps, scheduler startup data, client commands, and GUI membership."""
        expected_map = {record.profile_pub_key: record.buffer_key for record in self.records}
        with mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_profiles')       as gui_profiles, \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update') as gui_contact:
            _publish_profile_maps(self.records, self.queues)
            _queue_profile_catalog(self.records, self.queues)
            _publish_profile_runtime(self.records, self.queues, IntPortNumberTor(9050), test_run=False)

        map_queues = (self.queues.from_onion_to_sxy_profile_buffer_keys,
                      self.queues.from_onion_to_gwd_profile_buffer_keys,
                      self.queues.from_txp_to_gmm_profile_buffer_keys,
                      self.queues.relay_gui_profile_buffer_keys)
        for destination in map_queues:
            self.assertEqual(destination.get_nowait(), expected_map)
            self.assertEqual(destination.get_nowait(), expected_map)
        self.assertEqual(self.queues.from_txp_to_cli_buffer_key.get_nowait(), self.records[0].buffer_key)
        self.assertEqual(self.queues.from_tor_to_sch_client_tor_data.get_nowait(),
                         (9050, self.records[0].profile_pub_key))
        self.assertEqual(gui_profiles.call_count, 1)
        self.assertEqual(gui_contact.call_count, 2)

    def test_launch_test_publishes_buffer_keys_only_to_workers(self) -> None:
        """Keep Launch-Test buffer keys out of the GUI cache queue."""
        expected_map = {record.profile_pub_key: record.buffer_key for record in self.records}

        _publish_profile_runtime(self.records, self.queues, IntPortNumberTor(9050), test_run=True)

        worker_queues = (self.queues.from_onion_to_sxy_profile_buffer_keys,
                         self.queues.from_onion_to_gwd_profile_buffer_keys,
                         self.queues.from_txp_to_gmm_profile_buffer_keys)
        for destination in worker_queues:
            self.assertEqual(destination.get_nowait(), expected_map)
        self.assertTrue(self.queues.relay_gui_profile_buffer_keys.empty())

    def test_contact_reconciliation_removes_and_adds_each_partition(self) -> None:
        """Send exact scheduler, manager, and GUI changes for contact-set deltas."""
        removed  = nick_to_contact_pub_key('Removed')
        pending  = nick_to_contact_pub_key('Pending')
        existing = nick_to_contact_pub_key('Existing')
        previous = registry_with(setup_record('Alice', existing=(removed,))).records()[0]
        current  = RelayProfileRuntimeRecord(replace(previous.setup, pending_contacts=(pending,), existing_contacts=(existing,)),
                                             previous.target_port)
        with mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update') as gui_update:
            _reconcile_profile_contacts(previous, current, self.queues)

        scheduler = []
        for _ in range(3):
            command = self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait()
            assert isinstance(command, tuple)
            scheduler.append(command)

        self.assertEqual([item[0] for item in scheduler],
                         [QueueSignal.RP_REMOVE_CONTACT_HEADER,
                          QueueSignal.RP_ADD_CONTACT_HEADER,
                          QueueSignal.RP_ADD_CONTACT_HEADER])
        self.assertEqual([item[2] for item in scheduler[1:]], [True, False])
        self.assertEqual(gui_update.call_count, 3)

    def test_offline_contact_reconciliation_skips_scheduler_addition(self) -> None:
        """Update manager and GUI state without starting clients for an offline profile."""
        contact  = nick_to_contact_pub_key('New')
        previous = registry_with(setup_record('Alice', online=False)).records()[0]
        current  = RelayProfileRuntimeRecord(replace(previous.setup, pending_contacts=(contact,)),
                                             previous.target_port)
        with mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update'):
            _reconcile_profile_contacts(previous, current, self.queues)

        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
        self.assertEqual(self.queues.from_rec_to_crm_contact_list_mgmt.get_nowait()[1], [contact])


class TestProfileReconciliation(unittest.TestCase):
    """Test incremental snapshot changes and rollback."""

    def setUp(self) -> None:
        """Create common reconciliation dependencies."""
        self.queues  = relay_queues()
        self.manager = mock.Mock(spec=MultiOnionServiceManager)

    def test_rejects_key_change_or_generation_regression_and_restores_snapshot(self) -> None:
        """Keep the prior registry intact when immutable state or ordering regresses."""
        original = setup_record('Alice', generation=4)
        cases    = (replace(original, buffer_key=BufferKey(nick_to_key('changed'))),
                    replace(original, generation=3))
        for changed in cases:
            with self.subTest(changed=changed):
                registry = registry_with(original)
                with self.assertRaises(ValueError):
                    reconcile_profile_snapshot(snapshot(changed), registry, self.manager, self.queues,
                                               IntPortNumberTor(9050), {})
                self.assertEqual(registry.records()[0].setup, original)

    def test_add_remove_and_existing_state_changes_are_reconciled(self) -> None:
        """Start a new profile, remove an old one, and toggle a retained profile."""
        removed   = setup_record('Removed')
        retained = setup_record('Retained')

        added_contact = nick_to_contact_pub_key('Added contact')
        added         = setup_record('Added', pending=(added_contact,))
        changed       = replace(retained, desired_online=False, generation=2)
        registry      = registry_with(removed, retained)

        previous_records = registry.records()
        removed_record, retained_record = previous_records
        processes = {removed_record.onion_address  : FakeProcess(),
                     retained_record.onion_address : FakeProcess()}
        factory = ProcessFactory()

        def status_for(address: str) -> OnionServiceStatus:
            """Return an online state for the newly registered profile."""
            record = registry.get(address)
            return service_status(record, OnionServiceState.ONLINE, 1)

        self.manager.bring_online.side_effect = status_for
        self.manager.take_offline.side_effect = lambda address: service_status(registry.get(address), OnionServiceState.OFFLINE, 2)
        self.manager.unregister.side_effect   = lambda address: service_status(removed_record,        OnionServiceState.OFFLINE, 2)

        with mock.patch('src.backend.relay.profile_runtime._deactivate_profile', wraps=_deactivate_profile) as deactivate, \
             mock.patch('src.backend.relay.profile_runtime._remove_profile_databases'), \
             mock.patch('src.backend.relay.profile_runtime.remove_contact_server_buffer_files'), \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update'), \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_profiles'):
            reconcile_profile_snapshot(snapshot(changed, added),
                                       registry,
                                       self.manager,
                                       self.queues,
                                       IntPortNumberTor(9050),
                                       cast(dict[str, Process], cast(object, processes)),
                                       cast(ProfileProcessFactory, cast(object, factory)))

        added_record = registry.get(added.onion_address)
        self.manager.register.assert_called_once()
        self.manager.bring_online.assert_called_once_with(added.onion_address)
        self.manager.take_offline.assert_called_once_with(retained.onion_address)

        deactivate.assert_called_once()
        self.assertNotIn(removed.onion_address, processes)
        self.assertIn(added.onion_address, processes)
        self.assertTrue(factory.processes[0].started)
        status_event = self.queues.relay_gui_profile_statuses.get_nowait()
        self.assertEqual(status_event[1:], (added.onion_address, True,
                                            f'Profile U:{added.onion_address[:5]} is online.'))
        self.assertEqual(self.queues.from_onion_to_sxy_profile_buffer_keys.get_nowait(),
                         {registry.get(retained.onion_address).profile_pub_key: retained.buffer_key,
                          added_record.profile_pub_key: added.buffer_key})

    def test_profile_refresh_keeps_service_running_when_only_generation_changes(self) -> None:
        """Skip stable profiles and query status only for generation-only refreshes."""
        original = setup_record('Alice')
        registry = registry_with(original)
        record   = registry.records()[0]
        self.manager.status.return_value = service_status(record, OnionServiceState.ONLINE, 3)

        with mock.patch('src.backend.relay.profile_runtime._publish_profile_maps'), \
             mock.patch('src.backend.relay.profile_runtime._queue_profile_catalog'), \
             mock.patch('src.backend.relay.profile_runtime._reconcile_profile_contacts'):
            reconcile_profile_snapshot(snapshot(original),
                                       registry, self.manager, self.queues, IntPortNumberTor(9050), {})
            reconcile_profile_snapshot(snapshot(replace(original, generation=2)),
                                       registry, self.manager, self.queues, IntPortNumberTor(9050), {})

        self.manager.bring_online.assert_not_called()
        self.manager.take_offline.assert_not_called()
        self.manager.status.assert_called_once_with(original.onion_address)

    def test_added_profile_failure_restores_registry_maps_and_closes_resources(self) -> None:
        """Rollback an endpoint added during a failed snapshot refresh."""
        original = setup_record('Alice')
        added    = setup_record('Bob')
        registry = registry_with(original)
        process_map: dict[str, FakeProcess] = {}
        factory = ProcessFactory()
        sender  = mock.Mock()
        self.manager.register.side_effect = RuntimeError('publish setup failed')
        with mock.patch('src.backend.relay.profile_runtime.Pipe', return_value=(mock.Mock(), sender)), \
             mock.patch('src.backend.relay.profile_runtime._publish_profile_maps') as publish:
            with self.assertRaisesRegex(RuntimeError, 'publish setup failed'):
                reconcile_profile_snapshot(snapshot(original, added),
                                           registry,
                                           self.manager,
                                           self.queues,
                                           IntPortNumberTor(9050),
                                           cast(dict[str, Process], cast(object, process_map)),
                                           cast(ProfileProcessFactory, cast(object, factory)),
                                           {})

        self.assertEqual(tuple(item.setup for item in registry.records()), (original,))
        self.assertEqual(process_map, {})
        self.assertTrue(factory.processes[0].terminated)
        self.assertEqual(factory.processes[0].joined, [1.0])
        sender.close.assert_called_once_with()
        publish.assert_called_once_with(registry.records(), self.queues)

    def test_unexpected_tor_publication_failure_can_be_retried(self) -> None:
        """A controller exception must not leave a new account registered but unpublished."""
        class TorPublicationError(stem.ControllerError):
            """Model a controller error outside Relay's usual validation errors."""

        original, added = setup_record('Alice'), setup_record('Bob')
        registry = registry_with(original)
        processes: dict[str, FakeProcess] = {}
        factory = ProcessFactory()
        self.manager.bring_online.side_effect = TorPublicationError('publication failed')

        with self.assertRaisesRegex(TorPublicationError, 'publication failed'):
            reconcile_profile_snapshot(snapshot(original, added), registry, self.manager,
                                       self.queues, IntPortNumberTor(9050),
                                       cast(dict[str, Process], cast(object, processes)),
                                       cast(ProfileProcessFactory, cast(object, factory)))

        self.assertEqual(tuple(record.setup for record in registry.records()), (original,))
        self.assertNotIn(added.onion_address, processes)
        self.assertTrue(factory.processes[0].terminated)

        self.manager.bring_online.side_effect = lambda address: service_status(
            registry.get(address), OnionServiceState.ONLINE, 1)
        reconcile_profile_snapshot(snapshot(original, added), registry, self.manager,
                                   self.queues, IntPortNumberTor(9050),
                                   cast(dict[str, Process], cast(object, processes)),
                                   cast(ProfileProcessFactory, cast(object, factory)))

        self.assertIn(added.onion_address, processes)
        self.assertEqual(self.manager.bring_online.call_count, 2)

    def test_partial_multi_profile_addition_rolls_back_missing_and_dead_processes(self) -> None:
        """Continue reverse rollback when a process vanished and another already exited."""
        alice, bob = setup_record('Alice'), setup_record('Bob')
        registry   = registry_with()
        process_map : dict[str, FakeProcess] = {}
        created     : list[FakeProcess]      = []

        def factory(**kwargs: Any) -> FakeProcess:
            """Create an already-exited child process for rollback."""
            process = FakeProcess(**kwargs)
            process.alive = False
            created.append(process)
            return process

        def publish(address: str) -> OnionServiceStatus:
            """Publish the first service and fail after losing the second process handle."""
            if address == bob.onion_address:
                process_map.pop(address)
                raise RuntimeError('second publication failed')
            return service_status(registry.get(address), OnionServiceState.ONLINE, 1)

        self.manager.bring_online.side_effect = publish
        self.manager.unregister.side_effect   = [ValidationError('already removed'),
                                                 service_status(RelayProfileRuntimeRecord(alice,
                                                                                          IntPortNumberFlask(18080)),
                                                                OnionServiceState.OFFLINE,
                                                                2)]

        with mock.patch('src.backend.relay.profile_runtime._publish_profile_maps'):
            with self.assertRaisesRegex(RuntimeError, 'second publication failed'):
                reconcile_profile_snapshot(snapshot(alice, bob),
                                           registry,
                                           self.manager,
                                           self.queues,
                                           IntPortNumberTor(9050),
                                           cast(dict[str, Process], cast(object, process_map)),
                                           cast(ProfileProcessFactory, cast(object, factory)))

        self.assertEqual(registry.records(), ())
        self.assertEqual(process_map, {})
        self.assertEqual(self.manager.unregister.call_count, 2)
        self.assertFalse(any(process.terminated for process in created))
        self.assertEqual(created[0].joined, [1.0])

    def test_added_offline_profile_uses_status_without_starting_clients(self) -> None:
        """Start its local endpoint while leaving Tor and outbound contacts paused."""
        offline  = setup_record('Offline', online=False)
        registry = registry_with()
        process_map: dict[str, FakeProcess] = {}
        factory = ProcessFactory()

        def status(address: str) -> OnionServiceStatus:
            """Return the expected offline state for the new profile."""
            return service_status(registry.get(address), OnionServiceState.OFFLINE, 0)

        self.manager.status.side_effect = status
        with mock.patch('src.backend.relay.profile_runtime._publish_profile_maps'), \
             mock.patch('src.backend.relay.profile_runtime._queue_profile_catalog'), \
             mock.patch('src.backend.relay.profile_runtime.queue_profile_client_state') as client_state, \
             mock.patch('src.backend.relay.profile_runtime._queue_gui_contact_updates'):
            reconcile_profile_snapshot(snapshot(offline),
                                       registry,
                                       self.manager,
                                       self.queues,
                                       IntPortNumberTor(9050),
                                       cast(dict[str, Process], cast(object, process_map)),
                                       cast(ProfileProcessFactory, cast(object, factory)))

        self.manager.status.assert_called_once_with(offline.onion_address)
        self.manager.bring_online.assert_not_called()
        client_state.assert_not_called()


class TestProfileDeactivationAndStorage(unittest.TestCase):
    """Test profile teardown and database cleanup boundaries."""

    def setUp(self) -> None:
        """Create one contacted profile and synchronous queues."""
        self.contact = nick_to_contact_pub_key('Alice contact')
        self.record  = registry_with(setup_record('Alice', existing=(self.contact,))).records()[0]
        self.queues  = relay_queues()
        self.manager = mock.Mock(spec=MultiOnionServiceManager)

    def test_deactivation_always_stops_endpoint_and_then_cleans_profile_state(self) -> None:
        """Remove service, process, token, contacts, databases, and publish offline status."""
        process   = FakeProcess()
        sender    = mock.Mock()
        processes = {self.record.onion_address: process}

        senders = {self.record.onion_address: cast(ProfileTokenSender, cast(object, sender))}
        self.manager.unregister.return_value = service_status(self.record, OnionServiceState.OFFLINE, 3)
        with mock.patch('src.backend.relay.profile_runtime.remove_contact_server_buffer_files') as remove_buffer, \
             mock.patch('src.backend.relay.profile_runtime._remove_profile_databases')          as remove_databases, \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update')     as gui_update:
            _deactivate_profile(self.record,
                                self.manager,
                                self.queues,
                                cast(dict[str, Process], cast(object, processes)),
                                senders)

        self.assertEqual(processes, {})
        self.assertTrue(process.terminated)
        self.assertEqual(process.joined, [1.0])
        sender.close.assert_called_once_with()
        remove_buffer.assert_called_once_with(self.contact, self.record.buffer_key, self.record.profile_pub_key)
        remove_databases.assert_called_once_with(self.record.profile_pub_key)
        gui_update.assert_called_once()
        status = self.queues.from_onion_to_rxp_profile_statuses.get_nowait()
        self.assertEqual((status.is_online, status.generation), (False, self.record.setup.generation + 3))

    def test_deactivation_finally_cleans_dead_process_when_service_removal_fails(self) -> None:
        """Close local resources even if Tor refuses the unregister request."""
        process       = FakeProcess()
        process.alive = False
        sender        = mock.Mock()

        senders = {self.record.onion_address: cast(ProfileTokenSender, cast(object, sender))}

        self.manager.unregister.side_effect = RuntimeError('Tor unavailable')

        with self.assertRaisesRegex(RuntimeError, 'Tor unavailable'):
            _deactivate_profile(self.record,
                                self.manager,
                                self.queues,
                                cast(dict[str, Process], cast(object, {self.record.onion_address: process})),
                                senders)

        self.assertFalse(process.terminated)
        self.assertEqual(process.joined, [1.0])
        sender.close.assert_called_once_with()

    def test_deactivation_without_optional_resources_still_emits_offline_state(self) -> None:
        """Report the profile offline even if its process and token map are already gone."""
        self.manager.unregister.return_value = service_status(self.record, OnionServiceState.OFFLINE, 1)
        with mock.patch('src.backend.relay.profile_runtime.remove_contact_server_buffer_files'), \
             mock.patch('src.backend.relay.profile_runtime._remove_profile_databases'), \
             mock.patch('src.backend.relay.profile_runtime.queue_relay_gui_contact_update'):
            _deactivate_profile(self.record, self.manager, self.queues, {})

        self.assertFalse(self.queues.from_onion_to_rxp_profile_statuses.empty())

    def test_database_cleanup_removes_each_scoped_file_and_tolerates_missing_files(self) -> None:
        """Attempt every profile database path even when alternating files are absent."""
        with mock.patch('src.backend.relay.profile_runtime.get_working_dir', return_value='/work'), \
             mock.patch('src.backend.relay.profile_runtime.profile_buffer_database_name', side_effect=lambda name, _profile: f'scoped_{name}'), \
             mock.patch('src.backend.relay.profile_runtime.os.remove',                    side_effect=[None, FileNotFoundError] * 6) as remove:
            _remove_profile_databases(self.record.profile_pub_key)

        expected_paths = []
        for database_name in (DBName.PENDING_KEYS,
                              DBName.RELAY_GROUPS,
                              DBName.RELAY_CONTACT_REQUESTS,
                              DBName.RELAY_MIGRATION_REQUESTS,
                              DBName.RELAY_MIGRATION_RESPONSES,
                              DBName.RELAY_MIGRATION_INBOX):
            path = f'/work/user_data/{ProgramID.RP}_scoped_{database_name}'
            expected_paths.extend([mock.call(path), mock.call(f'{path}_temp')])
        self.assertEqual(remove.call_args_list, expected_paths)
