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

---

Activate and reconcile validated Relay profile snapshots atomically.
"""

import os

from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime, timezone
from multiprocessing import Pipe, Process
from typing import Callable, Optional as O, TYPE_CHECKING

import stem

from src.backend.relay.commands.management.manage_contacts import remove_contact_from_outgoing_queues
from src.backend.relay.gui_events import (
    queue_relay_gui_contact_update,
    queue_relay_gui_profile_status,
    queue_relay_gui_profiles,
    queue_relay_gui_tor_status,
)
from src.backend.relay.onion_service_manager import MultiOnionServiceManager, OnionServiceSpec, OnionServiceState
from src.backend.relay.process_server_flask import process_flask_server
from src.backend.relay.profile_registry import RelayProfileRegistry, RelayProfileRuntimeRecord
from src.backend.relay.server.write_to_server_buffer_file import remove_contact_server_buffer_files
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.profile_policy import ProfileOnlinePolicy
from src.common.exceptions import ValidationError
from src.common.statics import DataDir, DBName, ProgramID, QueueSignal
from src.common.types_custom import BoolIsPending, BoolUnitTesting, IntPortNumberTor
from src.common.utils.io import get_working_dir
from src.database.database import profile_buffer_database_name
from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus

if TYPE_CHECKING:
    from src.backend.relay.process_onion_service import ProfileTokenSender
    from src.common.queues import RelayQueue
    from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles


ProcessFactory = Callable[..., Process]


def profile_status_generation(record: RelayProfileRuntimeRecord, publication_generation: int) -> int:
    """Place Relay publication ordering after the trusted profile snapshot generation."""
    return record.setup.generation + publication_generation


def apply_profile_policy_to_snapshot(snapshot  : 'DatagramRelaySetupProfiles',
                                     policy    : ProfileOnlinePolicy,
                                     timestamp : O[datetime] = None,
                                     *,
                                     login     : bool        = False,
                                     ) -> 'DatagramRelaySetupProfiles':
    """Replace Source's last-requested state with Relay-evaluated login/schedule policy."""
    from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles

    now      = timestamp or datetime.now(timezone.utc)
    profiles = tuple(snapshot.profiles)
    if login:
        policy.begin_session(profiles, now)
    else:
        policy.evaluate(profiles, now)
    effective = tuple(replace(profile, desired_online=policy.desired_state(profile, now))
                      for profile in profiles)
    return DatagramRelaySetupProfiles(profiles               = effective,
                                      allow_contact_requests = snapshot.allow_contact_requests,
                                      timestamp              = snapshot.timestamp)


def activate_profile_snapshot(snapshot              : 'DatagramRelaySetupProfiles',
                              registry              : RelayProfileRegistry,
                              service_manager       : MultiOnionServiceManager,
                              queues                : 'RelayQueue',
                              tor_port              : IntPortNumberTor,
                              process_factory       : ProcessFactory                     = Process,
                              profile_token_senders : O['dict[str, ProfileTokenSender]'] = None,
                              *,
                              test_run              : bool                               = False,
                              ) -> tuple[Process, ...]:
    """Start endpoints and Onion Services, then publish downstream state atomically.

    No client or buffer-key projection is exposed until every requested service
    has registered and every desired-online service has published successfully.
    """
    previous_records  = registry.records()
    previous_requests = registry.allow_contact_requests
    registry.apply_snapshot(snapshot)
    records = registry.records()
    if not records:
        return ()

    server_processes : list[Process] = []
    registered       : list[str]     = []
    try:
        for record in records:
            token_receiver = None
            if profile_token_senders is not None:
                token_receiver, token_sender = Pipe(duplex=False)
                profile_token_senders[record.onion_address] = token_sender
            process = process_factory(name   = f'flask_{record.onion_address[:8]}',
                                      target = process_flask_server,
                                      args   = (queues,
                                                record.url_token_private_key.x448_pub_key,
                                                record.target_port,
                                                BoolUnitTesting(False),
                                                record.onion_address,
                                                record.buffer_key,
                                                token_receiver))
            process.start()
            server_processes.append(process)
            service_manager.register(OnionServiceSpec(record.setup.onion_private_key,
                                                      record.target_port))
            registered.append(record.onion_address)

        for record in records:
            status = (service_manager.bring_online(record.onion_address)
                      if record.setup.desired_online
                      else service_manager.status(record.onion_address))
            queues.from_onion_to_rxp_profile_statuses.put(
                DatagramProfileOnlineStatus(record.profile_pub_key,
                                            record.setup.desired_online,
                                            profile_status_generation(record, status.generation),
                                            timestamp=datetime.now()))

    except (KeyError, OSError, RuntimeError, ValidationError, ValueError):
        for onion_address in reversed(registered):
            try:
                service_manager.unregister(onion_address)
            except (KeyError, OSError, RuntimeError, ValidationError, ValueError):
                pass
        for process in reversed(server_processes):
            if process.is_alive():
                process.terminate()
            process.join(timeout=1.0)
        if profile_token_senders is not None:
            for sender in profile_token_senders.values():
                sender.close()
            profile_token_senders.clear()
        registry.restore_records(previous_records, previous_requests)
        raise

    _publish_profile_runtime(records, queues, tor_port, test_run=test_run)
    queue_relay_gui_profiles(
        queues,
        tuple((record.onion_address,
               record.setup.confirmation_code.hr_code,
               bool(record.setup.desired_online))
              for record in records))
    for record in records:
        state   = 'online' if record.setup.desired_online else 'offline'
        message = f'Profile U:{record.onion_address[:5]} is {state}.'
        queue_relay_gui_profile_status(queues,
                                       record.onion_address,
                                       bool(record.setup.desired_online),
                                       message)
        queue_relay_gui_tor_status(queues, message)
    return tuple(server_processes)


def reconcile_profile_snapshot(snapshot              : 'DatagramRelaySetupProfiles',
                               registry              : RelayProfileRegistry,
                               service_manager       : MultiOnionServiceManager,
                               queues                : 'RelayQueue',
                               tor_port              : IntPortNumberTor,
                               server_processes      : dict[str, Process],
                               process_factory       : ProcessFactory                     = Process,
                               profile_token_senders : O['dict[str, ProfileTokenSender]'] = None,
                               ) -> None:
    """Reconcile an updated Source-authoritative snapshot without restarting existing profiles."""
    _ = tor_port  # Retain the onboarding call signature while reconciliation uses live service state.

    previous_records    = registry.records()
    previous_by_address = {record.onion_address: record for record in previous_records}
    previous_requests   = registry.allow_contact_requests
    registry.apply_snapshot(snapshot)

    current_records    = registry.records()
    current_by_address = {record.onion_address: record for record in current_records}

    for address in previous_by_address.keys() & current_by_address.keys():
        previous = previous_by_address[address]
        current  = current_by_address[address]
        if (previous.setup.onion_private_key.raw_private_bytes != current.setup.onion_private_key.raw_private_bytes
                or previous.buffer_key.raw_bytes != current.buffer_key.raw_bytes):
            registry.restore_records(previous_records, previous_requests)
            raise ValueError('Existing Relay profile key material changed during snapshot refresh.')
        if current.setup.generation < previous.setup.generation:
            registry.restore_records(previous_records, previous_requests)
            raise ValueError('Existing Relay profile generation regressed during snapshot refresh.')

    added_addresses = tuple(address for address in current_by_address if address not in previous_by_address)

    rollback_records = previous_records
    started_addresses: list[str] = []
    try:
        for address in added_addresses:
            record         = current_by_address[address]
            token_receiver = None
            if profile_token_senders is not None:
                token_receiver, token_sender = Pipe(duplex=False)
                profile_token_senders[address] = token_sender
            process = process_factory(name   = f'flask_{address[:8]}',
                                      target = process_flask_server,
                                      args   = (queues,
                                                record.url_token_private_key.x448_pub_key,
                                                record.target_port,
                                                BoolUnitTesting(False),
                                                address,
                                                record.buffer_key,
                                                token_receiver))
            process.start()
            server_processes[address] = process
            started_addresses.append(address)
            service_manager.register(OnionServiceSpec(record.setup.onion_private_key,
                                                      record.target_port))
            status = (service_manager.bring_online(address)
                      if record.setup.desired_online
                      else service_manager.status(address))
            queues.from_onion_to_rxp_profile_statuses.put(
                DatagramProfileOnlineStatus(record.profile_pub_key,
                                            record.setup.desired_online,
                                            profile_status_generation(record, status.generation),
                                            timestamp=datetime.now()))

        removed_addresses = tuple(address for address in previous_by_address if address not in current_by_address)
        for address in removed_addresses:
            _deactivate_profile(previous_by_address[address],
                                service_manager,
                                queues,
                                server_processes,
                                profile_token_senders)
            # Completed retirements must not be restored after a later cleanup failure.
            rollback_records = tuple(record for record in rollback_records if record.onion_address != address)
    except (KeyError, OSError, RuntimeError, ValidationError, ValueError, stem.ControllerError):
        # Retain unfinished work so an identical snapshot can retry it.
        for address in reversed(started_addresses):
            try:
                service_manager.unregister(address)
            except (KeyError, OSError, RuntimeError, ValidationError, ValueError, stem.ControllerError):
                pass
            rollback_process = server_processes.pop(address) if address in server_processes else None
            if rollback_process is not None:
                if rollback_process.is_alive():
                    rollback_process.terminate()
                rollback_process.join(timeout=1.0)
            if profile_token_senders is not None and address in profile_token_senders:
                profile_token_senders.pop(address).close()
        registry.restore_records(rollback_records, previous_requests)
        # Revoke retired profiles' keys even when their cleanup must be retried.
        active_records = tuple(record for record in rollback_records if record.onion_address in current_by_address)
        _publish_profile_maps(active_records, queues)
        raise

    # One producer publishes keys before any clients that need them, including profile removal updates.
    queues.from_rec_to_sch_client_contact_mgmt_commands.put(
        {record.profile_pub_key: record.url_token_private_key for record in current_records})

    for address in added_addresses:
        record = current_by_address[address]
        if record.setup.desired_online:
            queue_profile_client_state(queues, record, online=True)
        for contacts in (record.pending_contacts, record.existing_contacts):
            if contacts:
                queues.from_rec_to_crm_contact_list_mgmt.put(
                    (QueueSignal.RP_ADD_CONTACT_HEADER, list(contacts), record.profile_pub_key))
        _queue_gui_contact_updates(queues,
                                   QueueSignal.RP_ADD_CONTACT_HEADER,
                                   record.pending_contacts | record.existing_contacts,
                                   record.onion_address)

    # A contact removed from one profile and added to another has migrated.
    contacts_added_to_profiles: set[OnionPublicKeyContact] = set()
    for address, current in current_by_address.items():
        previous_destination = previous_by_address.get(address)

        previous_contacts = (frozenset() if previous_destination is None
                             else previous_destination.pending_contacts | previous_destination.existing_contacts)
        current_contacts = current.pending_contacts | current.existing_contacts
        contacts_added_to_profiles.update(current_contacts - previous_contacts)

    for address in previous_by_address.keys() & current_by_address.keys():
        previous = previous_by_address[address]
        current  = current_by_address[address]
        _reconcile_profile_contacts(previous, current, queues,
                                    contacts_added_to_profiles=frozenset(contacts_added_to_profiles))
        desired_changed    = previous.setup.desired_online != current.setup.desired_online
        generation_changed = previous.setup.generation != current.setup.generation

        # The registry records intent before Tor applies it; retry incomplete removals.
        retry_offline = (not current.setup.desired_online
                         and service_manager.status(address).state != OnionServiceState.OFFLINE)
        if not desired_changed and not generation_changed and not retry_offline:
            continue
        if desired_changed or retry_offline:
            status = (service_manager.bring_online(address)
                      if current.setup.desired_online
                      else service_manager.take_offline(address))
            queue_profile_client_state(queues,
                                       current,
                                       online=bool(current.setup.desired_online))
        else:
            status = service_manager.status(address)
        queues.from_onion_to_rxp_profile_statuses.put(
            DatagramProfileOnlineStatus(current.profile_pub_key,
                                        current.setup.desired_online,
                                        profile_status_generation(current, status.generation),
                                        timestamp=datetime.now()))

    _publish_profile_maps(current_records, queues)
    _queue_profile_catalog(current_records, queues)
    for address in added_addresses:
        record  = current_by_address[address]
        state   = 'online' if record.setup.desired_online else 'offline'
        message = f'Profile U:{address[:5]} is {state}.'
        queue_relay_gui_profile_status(queues, address, bool(record.setup.desired_online), message)
        queue_relay_gui_tor_status(queues, message)


def _deactivate_profile(record                : RelayProfileRuntimeRecord,
                        service_manager       : MultiOnionServiceManager,
                        queues                : 'RelayQueue',
                        server_processes      : dict[str, Process],
                        profile_token_senders : O['dict[str, ProfileTokenSender]'] = None,
                        ) -> None:
    """Stop a profile endpoint and clean its data before forgetting its service."""
    address = record.onion_address
    process = server_processes.pop(address) if address in server_processes else None
    if process is not None:
        if process.is_alive():
            process.terminate()
        process.join(timeout=1.0)
    if profile_token_senders is not None and address in profile_token_senders:
        profile_token_senders.pop(address).close()

    contacts = tuple(record.pending_contacts | record.existing_contacts | set(record.setup.migration_contacts))
    if contacts:
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_REMOVE_CONTACT_HEADER, list(contacts), BoolIsPending(False), None, record.profile_pub_key, None, False))
        queues.from_rec_to_crm_contact_list_mgmt.put(
            (QueueSignal.RP_REMOVE_CONTACT_HEADER, list(contacts), record.profile_pub_key))
        _queue_gui_contact_updates(queues,
                                   QueueSignal.RP_REMOVE_CONTACT_HEADER,
                                   contacts,
                                   record.onion_address)
    with queues.server_buffer_lock:
        for contact in contacts:
            remove_contact_from_outgoing_queues(queues, contact, record.profile_pub_key)
            remove_contact_server_buffer_files(contact, record.buffer_key, record.profile_pub_key)
    _remove_profile_databases(record.profile_pub_key)
    # Keep service registration available for a retry until filesystem cleanup succeeds.
    generation = service_manager.unregister(address).generation
    queues.from_onion_to_rxp_profile_statuses.put(
        DatagramProfileOnlineStatus(record.profile_pub_key,
                                    False,
                                    profile_status_generation(record, generation),
                                    timestamp=datetime.now()))


def _reconcile_profile_contacts(previous                   : RelayProfileRuntimeRecord,
                                current                    : RelayProfileRuntimeRecord,
                                queues                     : 'RelayQueue',
                                *,
                                contacts_added_to_profiles : frozenset[OnionPublicKeyContact] = frozenset(),
                                ) -> None:
    """Reconcile contact routes and mark moves within the same atomic snapshot."""
    previous_contacts  = previous.pending_contacts | previous.existing_contacts
    current_contacts   = current.pending_contacts  | current.existing_contacts
    removed            = previous_contacts - current_contacts
    removed_migrations = set(previous.setup.migration_contacts) - set(current.setup.migration_contacts) - current_contacts

    if removed_migrations:
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_REMOVE_CONTACT_HEADER, list(removed_migrations), BoolIsPending(False),
             None, current.profile_pub_key, None, False))
    added_pending  = current.pending_contacts - previous.pending_contacts - previous.existing_contacts
    added_existing = current.existing_contacts - previous.pending_contacts - previous.existing_contacts

    if removed:
        migrated = removed & contacts_added_to_profiles
        deleted  = removed - migrated
        for contacts, command in ((deleted, QueueSignal.RP_REMOVE_CONTACT_HEADER),
                                  (migrated, QueueSignal.RP_MIGRATE_CONTACT_HEADER)):
            if contacts:
                queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                    (command, list(contacts), BoolIsPending(False), None, current.profile_pub_key, None, False))
        queues.from_rec_to_crm_contact_list_mgmt.put(
            (QueueSignal.RP_REMOVE_CONTACT_HEADER, list(removed), current.profile_pub_key))
        _queue_gui_contact_updates(queues,
                                   QueueSignal.RP_REMOVE_CONTACT_HEADER,
                                   removed,
                                   current.onion_address)
    added_migrations = set(current.setup.migration_contacts) - set(previous.setup.migration_contacts)

    if added_migrations and previous.setup.desired_online and current.setup.desired_online:
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_ADD_CONTACT_HEADER, list(added_migrations), BoolIsPending(False),
             None, current.profile_pub_key, current.buffer_key, True))

    for contacts, pending in ((added_pending, True), (added_existing, False)):
        if not contacts:
            continue
        if previous.setup.desired_online and current.setup.desired_online:
            queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                (QueueSignal.RP_ADD_CONTACT_HEADER,
                 list(contacts),
                 BoolIsPending(pending),
                 None,
                 current.profile_pub_key,
                 current.buffer_key, False))
        queues.from_rec_to_crm_contact_list_mgmt.put(
            (QueueSignal.RP_ADD_CONTACT_HEADER, list(contacts), current.profile_pub_key))
        _queue_gui_contact_updates(queues,
                                   QueueSignal.RP_ADD_CONTACT_HEADER,
                                   contacts,
                                   current.onion_address)


def queue_profile_client_state(queues : 'RelayQueue',
                               record : RelayProfileRuntimeRecord,
                               *,
                               online : bool,
                               ) -> None:
    """Pause or recreate every outbound client owned by one local profile."""
    if not online:
        contacts = sorted(record.pending_contacts | record.existing_contacts | set(record.setup.migration_contacts),
                          key=lambda item: item.public_bytes_raw)
        if contacts:
            queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                (QueueSignal.RP_REMOVE_CONTACT_HEADER,
                 contacts,
                 BoolIsPending(False),
                 None,
                 record.profile_pub_key, None, False))
        return

    for contact_set, pending in ((record.pending_contacts,  True),
                                 (record.existing_contacts, False)):
        if not contact_set:
            continue
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_ADD_CONTACT_HEADER,
             sorted(contact_set, key=lambda item: item.public_bytes_raw),
             BoolIsPending(pending),
             None,
             record.profile_pub_key,
             record.buffer_key, False))

    if record.setup.migration_contacts:
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_ADD_CONTACT_HEADER, list(record.setup.migration_contacts), BoolIsPending(False),
             None, record.profile_pub_key, record.buffer_key, True))


def _remove_profile_databases(profile_pub_key: OnionPublicKeyProfile) -> None:
    """Remove a retired profile's databases and interrupted atomic writes."""
    for database_name in (DBName.PENDING_KEYS,
                          DBName.RELAY_GROUPS,
                          DBName.RELAY_CONTACT_REQUESTS,
                          DBName.RELAY_MIGRATION_REQUESTS,
                          DBName.RELAY_MIGRATION_RESPONSES,
                          DBName.RELAY_MIGRATION_INBOX):
        scoped_name = profile_buffer_database_name(database_name, profile_pub_key)
        path = os.path.join(get_working_dir(), DataDir.USER_DATA, f'{ProgramID.RP}_{scoped_name}')
        for database_path in (path, f'{path}_temp'):
            try:
                os.remove(database_path)
            except FileNotFoundError:
                pass


def _publish_profile_maps(records : tuple[RelayProfileRuntimeRecord, ...],
                          queues  : 'RelayQueue',
                          *,
                          persist : bool = True,
                          ) -> None:
    """Share profile keys and open GUI caches for regular profiles."""
    profile_buffer_keys = {record.profile_pub_key: record.buffer_key for record in records}
    queues.from_onion_to_sxy_profile_buffer_keys.put(profile_buffer_keys)
    queues.from_onion_to_gwd_profile_buffer_keys.put(profile_buffer_keys)
    queues.from_txp_to_gmm_profile_buffer_keys  .put(profile_buffer_keys)
    if persist:
        queues.relay_gui_profile_buffer_keys.put(profile_buffer_keys)


def _queue_profile_catalog(records: tuple[RelayProfileRuntimeRecord, ...], queues: 'RelayQueue') -> None:
    queue_relay_gui_profiles(
        queues,
        tuple((record.onion_address,
               record.setup.confirmation_code.hr_code,
               bool(record.setup.desired_online))
              for record in records))


def _publish_profile_runtime(records  : tuple[RelayProfileRuntimeRecord, ...],
                             queues   : 'RelayQueue',
                             tor_port : IntPortNumberTor,
                             *,
                             test_run : bool,
                             ) -> None:
    """Release BufferKeys and composite client commands after successful activation."""
    first = records[0]
    _publish_profile_maps(records, queues, persist=not test_run)
    queues.from_rec_to_sch_client_contact_mgmt_commands.put(
        {record.profile_pub_key: record.url_token_private_key for record in records})

    # Publish the scheduler's initial key and Tor connection before client commands.
    queues.from_txp_to_cli_buffer_key     .put(           first.buffer_key)
    queues.from_tor_to_sch_client_tor_data.put((tor_port, first.profile_pub_key))

    for record in records:
        if record.setup.desired_online:
            queue_profile_client_state(queues, record, online=True)
        # Launch-Test uses pending contacts to start clients and allows their
        # incoming requests to reach the GUI.
        pending_contacts = () if test_run else record.setup.pending_contacts
        for contacts in (pending_contacts, record.setup.existing_contacts):
            if contacts:
                queues.from_rec_to_crm_contact_list_mgmt.put(
                    (QueueSignal.RP_ADD_CONTACT_HEADER, list(contacts), record.profile_pub_key))
        _queue_gui_contact_updates(queues,
                                   QueueSignal.RP_ADD_CONTACT_HEADER,
                                   set(pending_contacts) | record.existing_contacts,
                                   record.onion_address)


def _queue_gui_contact_updates(queues          : 'RelayQueue',
                               command         : QueueSignal,
                               contacts        : Iterable[OnionPublicKeyContact],
                               profile_address : str,
                               ) -> None:
    """Mirror profile-snapshot contact membership into Relay GUI state."""
    for contact in sorted(contacts, key=lambda item: item.public_bytes_raw):
        queue_relay_gui_contact_update(queues,
                                       profile_address,
                                       command,
                                       contact.onion_address)
