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

import os
import sys

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime
from multiprocessing import Process, Queue
from pathlib import Path
from queue import Empty
from typing import Optional as O, TypeVar

from src.backend.relay.classify_file import read_classified_file
from src.backend.relay.entities import (
    RelayContactCircuits,
    RelayContactRequest,
    RelayContactUpdate,
    RelayDeletedPublicKey,
    RelayFingerprintExport,
    RelayGroupDeletion,
    RelayGroupEvent,
    RelayGroupRefreshEvent,
    RelayLogEvent,
    RelayMigrationRequest,
    RelayMigrationResponse,
    RelayPartialPublicKey,
    RelayPublicKeyInput,
    RelayPartialTFCAddress,
    RelayProfile,
    RelayPublicKey,
)
from src.backend.relay.process_client_scheduler import process_client_scheduler
from src.backend.relay.process_contact_request_manager import process_contact_request_manager
from src.backend.relay.process_diff_check_addresses import process_address_diff_checker
from src.backend.relay.process_diff_check_pub_keys import process_pub_key_diff_checker
from src.backend.relay.process_dst_outgoing import process_dst_outgoing
from src.backend.relay.process_gateway_dispatcher import process_gateway_dispatcher
from src.backend.relay.process_group_msg_manager import process_group_msg_manager
from src.backend.relay.process_onion_service import process_onion_service
from src.backend.relay.process_server_proxy import process_server_proxy
from src.backend.relay.process_traffic_masking_void import process_traffic_masking_void
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.entities.group_id import GroupID
from src.common.exceptions import CheckInputError, CriticalError, ValidationError
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsRelay
from src.common.packet_tracking import PacketTrackingEvent
from src.common.process import process_gateway_reader, process_serial_gateway_reader
from src.common.queues import RelayQueue
from src.common.statics import CryptoVarLength, MonitorQueueSignal, PublicKeyEncoding
from src.common.types_custom import BoolRequireResends, BoolUnitTesting, IntStdInFD
from src.common.utils.encoding import b58decode, b58encode, encode_bound_public_key
from src.common.utils.io_replay import clear_packet_history
from src.database.db_pending_keys import PendingKeys
from src.database.db_relay_contact_requests import RelayContactRequests
from src.database.db_relay_migration_requests import RelayMigrationRequests
from src.database.db_relay_migration_responses import RelayMigrationResponses
from src.database.db_settings_relay import RelaySettings
from src.datagrams.rp_rx.classify_file import DatagramClassifyFileCancel
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest, MigrationRequestRecord
from src.gui.common.packet_tracking.persistence import persist_packet_tracking_event


QueueItem = TypeVar('QueueItem')

@dataclass(slots=True)
class RelayProgram:
    """Relay worker-process orchestrator used by the GUI runtime."""

    launch_arguments            : LaunchArgumentsRelay
    queues                      : RelayQueue
    gateway                     : Gateway
    process_list                : list[Process]
    relay_settings              : RelaySettings
    classify_file_token         : O[bytes] = field(default=None, repr=False)
    buffer_key                  : O[BufferKey] = None
    address                     : str = ''
    confirmation_code           : str = ''
    tor_status                  : str = 'Waiting for Onion Service configuration'
    profile_pending_keys        : dict[str, PendingKeys] = field(default_factory=dict)
    profiles                    : tuple[RelayProfile, ...] = ()
    active_profile_address      : str = ''
    setup_confirmation_required : bool = False

    profile_tor_status                       : dict[str, str]                                   = field(default_factory=dict)
    profile_online_status                    : dict[str, bool]                                  = field(default_factory=dict)
    contact_circuits                         : dict[tuple[str, str], RelayContactCircuits]      = field(default_factory=dict)
    _migration_request_caches                : dict[str, RelayMigrationRequests]                = field(default_factory=dict)
    _cached_migration_requests               : list[RelayMigrationRequest]                      = field(default_factory=list)
    _deferred_migration_requests             : dict[tuple[str, str], RelayMigrationRequest]     = field(default_factory=dict)
    _migration_response_caches               : dict[str, RelayMigrationResponses]               = field(default_factory=dict)
    _cached_migration_responses              : list[RelayMigrationResponse]                     = field(default_factory=list)
    _deferred_migration_responses            : dict[tuple[str, str], RelayMigrationResponse]    = field(default_factory=dict)
    _hidden_migration_ccodes                 : set[tuple[str, str]]                             = field(default_factory=set)
    _migration_requests_sent                 : dict[tuple[str, str], DatagramMigrationRequest]  = field(default_factory=dict)
    _received_migration_responses            : dict[tuple[str, str], RelayMigrationResponse]    = field(default_factory=dict)
    _contact_request_caches                  : dict[str, RelayContactRequests]                  = field(default_factory=dict)
    _cached_contact_request_replay           : list[RelayContactRequest]                        = field(default_factory=list)
    _contact_request_cache_replayed_profiles : set[str]                                         = field(default_factory=set)
    _deferred_contact_requests               : dict[tuple[str, str], RelayContactRequest]       = field(default_factory=dict)
    _reported_dead_processes                 : set[str]                                         = field(default_factory=set)
    _public_key_inputs                       : dict[tuple[bytes, bytes], RelayPartialPublicKey] = field(default_factory=dict)
    _public_key_input_numbers                : dict[tuple[bytes, bytes], list[int]]             = field(default_factory=dict)
    _public_key_sync_numbers                 : dict[tuple[bytes, bytes], int]                   = field(default_factory=dict)
    _relay_settings_received                 : bool                                             = False

    @classmethod
    def create(cls, launch_arguments: LaunchArgumentsRelay) -> 'RelayProgram':
        """Create the Relay runtime objects normally opened by Relay Program startup."""
        e2e_port = launch_arguments.e2e_test_port_number
        if e2e_port is not None and (not launch_arguments.local_test or not 1 <= e2e_port <= 65535):
            raise ValueError('Local E2E transport requires local testing and a valid port')
        queues   = RelayQueue()
        gateway  = Gateway(launch_arguments)
        stdin_fn = cls._stdin_fd()

        gateway_reader: Callable[[RelayQueue, Gateway], None] = process_gateway_reader
        if (launch_arguments.local_test_input is not None
                or (not launch_arguments.local_test and not launch_arguments.qubes and not launch_arguments.test_run
                    and gateway.settings.serial_interfaces)):
            gateway_reader = process_serial_gateway_reader

        scheduler_args = ((queues, gateway)
                          if e2e_port is None else
                          (queues, gateway, BoolUnitTesting(False), e2e_port))

        onion_args = ((queues, launch_arguments.test_run)
                      if e2e_port is None else
                      (queues, launch_arguments.test_run, e2e_port))

        process_list = [
            Process(name='gateway_reader',          target=gateway_reader,                  args=(queues, gateway                              )),
            Process(name='gateway_dispatcher',      target=process_gateway_dispatcher,      args=(queues, gateway                              )),
            Process(name='dst_outgoing',            target=process_dst_outgoing,            args=(queues, gateway                              )),
            Process(name='client_scheduler',        target=process_client_scheduler,        args=scheduler_args                                 ),
            Process(name='traffic_masking_void',    target=process_traffic_masking_void,    args=(queues,                                      )),
            Process(name='group_msg_manager',       target=process_group_msg_manager,       args=(queues,                                      )),
            Process(name='contact_request_manager', target=process_contact_request_manager, args=(queues,                                      )),
            Process(name='server_proxy',            target=process_server_proxy,            args=(queues,                                      )),
            Process(name='onion_service',           target=process_onion_service,           args=onion_args                                     ),
            Process(name='address_diff_checker',    target=process_address_diff_checker,    args=(queues, stdin_fn                             )),
            Process(name='pub_key_diff_checker',    target=process_pub_key_diff_checker,    args=(queues, launch_arguments.local_test          )),
        ]

        return cls(launch_arguments = launch_arguments,
                   queues           = queues,
                   gateway          = gateway,
                   process_list     = process_list,
                   relay_settings   = RelaySettings(program_id=launch_arguments.program_id))

    def start_processes(self) -> None:
        """Start Relay worker processes."""
        for process in self.process_list:
            if process.pid is None:
                process.start()

    def check_processes(self) -> None:
        """Raise if any required Relay worker is not running."""
        for process in self.process_list:
            if not process.is_alive():
                raise RuntimeError(f'Relay worker {process.name} is not running (exit code {process.exitcode}).')

    def stop_processes(self) -> None:
        """Stop Relay workers and let child-owning workers reap their children."""
        for process in self.process_list:
            if process.is_alive():
                process.terminate()

        for process in self.process_list:
            if process.pid is not None:
                timeout = 10.0 if process.name in ('gateway_reader', 'client_scheduler', 'onion_service') else 1.0
                process.join(timeout=timeout)

    def next_classify_prompt(self) -> O[bytes]:
        """Return only the latest Source-authorized file-selection prompt."""
        tokens = self._drain_queue(self.queues.relay_gui_classify_tokens)
        if not tokens:
            return None
        self.classify_file_token = tokens[-1]
        return self.classify_file_token

    def classify_file(self, token: bytes, path: O[Path]) -> None:
        """Queue the selected file or cancel only its still-current prompt."""
        if token != self.classify_file_token:
            return
        if path is None:
            self.queues.classify_uploads.put(DatagramClassifyFileCancel(token, datetime.now()))
        else:
            upload = read_classified_file(token, path)
            self.queues.classify_uploads.put(upload)
        self.classify_file_token = None

    def drain_log_events(self) -> list[RelayLogEvent]:
        """Return Relay log events emitted by worker processes."""
        events: list[RelayLogEvent] = []
        for timestamp, message in self._drain_queue(self.queues.relay_gui_log_messages):
            events.append(RelayLogEvent(timestamp, message))
        return events

    def drain_contact_requests(self) -> list[RelayContactRequest]:
        """Return restored and newly received contact requests."""
        requests = self._cached_contact_request_replay
        self._cached_contact_request_replay = []
        live_requests: list[RelayContactRequest] = []
        for timestamp, profile_address, source_address, shared_address in self._drain_queue(self.queues.relay_gui_contact_requests):
            address = shared_address or source_address
            live_requests.append(RelayContactRequest(timestamp,
                                                     address,
                                                     source_address if shared_address else '',
                                                     profile_address))

        for request in live_requests:
            self._cache_contact_request(request)
        return self._deduplicate_contact_requests((*requests, *live_requests))

    def drain_migration_requests(self) -> list[RelayMigrationRequest]:
        """Persist received notices and return them together with restored requests."""
        requests = {(request.profile_address, request.existing_address): request
                    for request in self._cached_migration_requests}
        self._cached_migration_requests = []
        for request in self._drain_queue(self.queues.relay_gui_migration_requests):
            if request.existing_address != request.new_address:
                self._cache_migration_request(request)
            requests[(request.profile_address, request.existing_address)] = request
        return list(requests.values())

    def drain_migration_request_closures(self) -> list[DatagramCloseMigrationRequest]:
        """Return contact-specific requests to close after Relay delivery is confirmed."""
        return self._drain_queue(self.queues.relay_gui_close_migration_requests)

    def drain_migration_responses(self) -> list[RelayMigrationResponse]:
        """\
        Match Bob's locally supplied code to Alice's saved public response.

        A response can arrive on either local profile before its matching
        request is available. Keep the inbox entry until the matched response
        has reached its original profile's cache. Both copies can safely be
        replayed if Relay restarts between the cache write and inbox removal.
        """
        changed_responses = {(response.profile_address, response.contact_address): response
                             for response in self._cached_migration_responses}
        self._cached_migration_responses = []

        # Codes arrive from Alice's Transmitter, never from Bob's server.
        for request in self._drain_queue(self.queues.relay_gui_migration_confirmation_codes):
            identity = (request.profile_pub_key.onion_address, request.pub_key_contact.onion_address)
            self._migration_requests_sent[identity] = request
            self._cache_migration_confirmation_code(request, reopen_response=True)
            response = self._received_migration_responses.get(identity)
            if (response is not None and response.confirmation_code != request.confirmation_code
                    and (not response.source_address or response.profile_address == response.source_address)):
                changed_responses[identity] = response

        incoming = self._drain_queue(self.queues.relay_gui_migration_responses)
        # A reply can precede its locally supplied request/code on a different IPC queue.
        incoming.extend(response for response in self._received_migration_responses.values()
                        if response.source_address and response.profile_address != response.source_address)

        profile_addresses = {profile.address for profile in self.profiles}
        deliveries: dict[tuple[str, str], list[RelayMigrationResponse]] = {}
        for response in incoming:
            if self._migration_response_is_dismissed(response):
                identity = response.source_address, response.contact_address
                if self._received_migration_responses.get(identity) is response:
                    self._received_migration_responses.pop(identity)
                self._discard_migration_delivery(response)
                continue

            delivery = response
            if response.source_address and response.profile_address != response.source_address:
                identity = response.source_address, response.contact_address
                if response.source_address not in profile_addresses:
                    if response.profile_address in profile_addresses:
                        if self._received_migration_responses.get(identity) is response:
                            self._received_migration_responses.pop(identity)
                        self._discard_migration_delivery(delivery)
                    else:
                        # Buffer keys and the local profile list arrive on separate queues.
                        self._received_migration_responses[identity] = response
                    continue
                sent_request = self._migration_requests_sent.get(identity)
                if sent_request is None:
                    self._received_migration_responses[identity] = response
                    continue
                if (sent_request.migration_request.new_profile.onion_address != response.new_address
                        or response.profile_address != response.new_address):
                    if self._received_migration_responses.get(identity) is response:
                        self._received_migration_responses.pop(identity)
                    self._discard_migration_delivery(delivery)
                    continue
                # Display/cache the confirmation on its original pending migration after destination delivery.
                response = replace(response, profile_address=response.source_address)

            identity = response.profile_address, response.contact_address
            changed_responses[identity] = response
            deliveries.setdefault(identity, []).append(delivery)

        # Retain replies so a late IPC delivery of the local code can refresh its card.
        for identity, response in changed_responses.items():
            response = self._attach_migration_confirmation_code(response)
            self._received_migration_responses[identity] = response
            if self._cache_migration_response(response):
                for delivery in deliveries.get(identity, []):
                    self._discard_migration_delivery(delivery)
            changed_responses[identity] = response

        for command in self._drain_queue(self.queues.relay_gui_hide_migration_ccodes):
            identity = (command.profile_pub_key.onion_address, command.contact_pub_key.onion_address)
            self._hidden_migration_ccodes.add(identity)
            if identity in self._received_migration_responses:
                changed_responses.setdefault(identity, self._received_migration_responses[identity])

        # Hide only the GUI projection; the stored response keeps its original code.
        for identity, response in changed_responses.items():
            if identity in self._hidden_migration_ccodes:
                changed_responses[identity] = replace(response, confirmation_code=None)
        return list(changed_responses.values())

    def drain_migration_response_closures(self) -> list[DatagramCloseMigrationResponse]:
        """Return response dismissals confirmed after Receiver's code is accepted."""
        return self._drain_queue(self.queues.relay_gui_close_migration_responses)

    def _attach_migration_confirmation_code(self, response: RelayMigrationResponse) -> RelayMigrationResponse:
        """Attach a locally supplied code only when its destination matches."""
        identity     = response.profile_address, response.contact_address
        sent_request = self._migration_requests_sent.get(identity)
        code         = response.confirmation_code
        if sent_request is not None:
            code = (sent_request.confirmation_code
                    if sent_request.migration_request.new_profile.onion_address == response.new_address else None)
        return replace(response, confirmation_code=code)

    def _cache_migration_confirmation_code(self,
                                           request         : DatagramMigrationRequest,
                                           *,
                                           reopen_response : bool = False,
                                           ) -> None:
        """Save a local code now or retain the request until its profile key arrives."""
        cache = self._migration_response_caches.get(request.profile_pub_key.onion_address)
        if cache is None or request.confirmation_code is None:
            return
        contact_address = request.pub_key_contact.onion_address
        new_address     = request.migration_request.new_profile.onion_address
        try:
            cache.add_confirmation_code(contact_address, new_address, request.confirmation_code)
            if reopen_response:
                cache.reopen_migration_response(contact_address, new_address)
        except (CheckInputError, OSError, ValidationError, ValueError) as error:
            self.queues.relay_gui_log_messages.put((datetime.now(), f'Could not save migration confirmation code: {error}'))

    def _migration_response_is_dismissed(self, response: RelayMigrationResponse) -> bool:
        """Check a peer delivery against dismissals on its original profile."""
        cache = self._migration_response_caches.get(response.source_address)
        return cache is not None and cache.is_migration_response_dismissed(response)

    def _cache_migration_response(self, response: RelayMigrationResponse) -> bool:
        """Save a response now or defer it until its profile key arrives."""
        identity = response.profile_address, response.contact_address
        self._deferred_migration_responses[identity] = response
        cache = self._migration_response_caches.get(response.profile_address)
        if cache is None:
            return False
        try:
            cache.add_migration_response(response)
        except (CheckInputError, OSError, ValidationError, ValueError) as error:
            self.queues.relay_gui_log_messages.put((datetime.now(), f'Could not save migration response: {error}'))
            return False
        self._deferred_migration_responses.pop(identity, None)
        return True

    def _discard_migration_delivery(self, response: RelayMigrationResponse) -> None:
        """Retire a delivery from the inbox of the profile that fetched it."""
        cache = self._migration_response_caches.get(response.profile_address)
        if cache is None or not response.source_address:
            return
        try:
            cache.inbox.discard(response)
        except (CheckInputError, CriticalError, OSError, ValidationError, ValueError) as error:
            self.queues.relay_gui_log_messages.put((datetime.now(), f'Could not retire migration delivery: {error}'))

    def _load_migration_response_cache(self,
                                       buffer_key      : BufferKey,
                                       profile_pub_key : OnionPublicKeyProfile,
                                       ) -> None:
        """Restore responses and local codes, then flush events waiting for the key."""
        profile_address  = profile_pub_key.onion_address
        replay_responses = profile_address not in self._migration_response_caches
        try:
            cache = RelayMigrationResponses(buffer_key, self.launch_arguments.program_id, profile_pub_key)
        except (CheckInputError, CriticalError, OSError, ValidationError, ValueError) as error:
            self._migration_response_caches.pop(profile_address, None)
            self.queues.relay_gui_log_messages.put((datetime.now(), f'Could not load migration responses: {error}'))
            return

        self._migration_response_caches[profile_address] = cache
        for contact_address, new_address, code in cache.get_confirmation_codes():
            contact = OnionPublicKeyContact.from_onion_address(contact_address)
            new     = OnionPublicKeyProfile.from_onion_address(new_address)
            record  = MigrationRequestRecord(profile_pub_key, new, (contact,))
            request = DatagramMigrationRequest(record, contact, confirmation_code=code)
            self._migration_requests_sent.setdefault((profile_address, contact_address), request)

        # A code received before the key takes precedence over an older disk record.
        requests = [request for (owner, _contact), request in self._migration_requests_sent.items()
                    if owner == profile_address]
        for request in requests:
            self._cache_migration_confirmation_code(request)

        deferred = [response for (owner, _contact), response in self._deferred_migration_responses.items()
                    if owner == profile_address]
        for response in deferred:
            if self._migration_response_is_dismissed(response):
                identity = response.profile_address, response.contact_address
                self._deferred_migration_responses.pop(identity)
                self._received_migration_responses.pop(identity, None)
                continue
            response = self._attach_migration_confirmation_code(response)
            self._cache_migration_response(response)
        if replay_responses:
            self._cached_migration_responses.extend(cache.get_list_of_migration_responses())
            try:
                for response in cache.inbox.responses():
                    self.queues.relay_gui_migration_responses.put(response)
            except (CheckInputError, CriticalError, OSError, ValidationError, ValueError) as error:
                self.queues.relay_gui_log_messages.put((datetime.now(), f'Could not load migration inbox: {error}'))
            # Keep newer live replies visible even if their disk write failed.
            self._cached_migration_responses.extend(
                response for (owner, _contact), response in self._deferred_migration_responses.items()
                if owner == profile_address
            )

    def remove_cached_migration_response(self,
                                         contact_address : str,
                                         profile_address : str,
                                         *,
                                         completed       : bool = False,
                                         ) -> None:
        """Persist a confirmed dismissal before removing its retained response."""
        cache = self._migration_response_caches.get(profile_address)
        if cache is None:
            raise ValidationError('Migration response cache is not available yet.')

        identity = profile_address, contact_address
        response = self._deferred_migration_responses.get(identity)
        if response is not None and response.source_address:
            cache.add_migration_response(response)
        cache.remove_migration_response(contact_address, completed=completed)

        if completed:
            self._migration_requests_sent.pop(identity, None)
        self._received_migration_responses.pop(identity, None)
        self._deferred_migration_responses.pop(identity, None)
        self._hidden_migration_ccodes.discard(identity)
        self._cached_migration_responses = [
            response for response in self._cached_migration_responses
            if (response.profile_address, response.contact_address) != identity
        ]

    def remove_cached_migration_request(self,
                                        existing_address : str,
                                        profile_address  : str,
                                        ) -> None:
        """Persist one profile's dismissal before removing its pending replay."""
        cache = self._migration_request_caches.get(profile_address)
        if cache is None:
            raise ValidationError('Migration request cache is not available yet.')
        cache.remove_migration_request(existing_address)

        identity = profile_address, existing_address
        self._deferred_migration_requests.pop(identity, None)
        self._cached_migration_requests = [
            request for request in self._cached_migration_requests
            if (request.profile_address, request.existing_address) != identity
        ]

    def _cache_migration_request(self, request: RelayMigrationRequest) -> None:
        """Save a received notice now or defer it until its profile key arrives."""
        identity = request.profile_address, request.existing_address
        self._deferred_migration_requests[identity] = request
        cache = self._migration_request_caches.get(request.profile_address)
        if cache is None:
            return
        try:
            cache.add_migration_request(request.timestamp, request.existing_address, request.new_address)
        except (CheckInputError, OSError, ValidationError, ValueError) as error:
            self.queues.relay_gui_log_messages.put((datetime.now(), f'Could not save migration request: {error}'))
            return
        self._deferred_migration_requests.pop(identity, None)

    def _load_migration_request_cache(self,
                                      buffer_key      : BufferKey,
                                      profile_pub_key : OnionPublicKeyProfile,
                                      ) -> None:
        """Load encrypted requests once and flush notices received before the key."""
        profile_address = profile_pub_key.onion_address
        replay_requests = profile_address not in self._migration_request_caches
        try:
            cache = RelayMigrationRequests(buffer_key, self.launch_arguments.program_id, profile_pub_key)
        except (CheckInputError, CriticalError, OSError, ValidationError, ValueError) as error:
            self._migration_request_caches.pop(profile_address, None)
            self.queues.relay_gui_log_messages.put((datetime.now(), f'Could not load migration requests: {error}'))
            return

        self._migration_request_caches[profile_address] = cache
        deferred = [request for (owner, _address), request in self._deferred_migration_requests.items()
                    if owner == profile_address]
        for request in deferred:
            self._cache_migration_request(request)
        if replay_requests:
            self._cached_migration_requests.extend(
                RelayMigrationRequest(timestamp, existing_address, new_address, profile_address)
                for timestamp, existing_address, new_address in cache.get_list_of_migration_requests())

    def drain_partial_tfc_addresses(self) -> list[RelayPartialTFCAddress]:
        """Return partial TFC address input updates."""
        partial_addresses: list[RelayPartialTFCAddress] = []
        for timestamp, partial_address, profile_address in self._drain_queue(self.queues.relay_gui_partial_tfc_addresses):
            partial_addresses.append(RelayPartialTFCAddress(timestamp, partial_address, profile_address))
        return partial_addresses

    def drain_partial_address_changes(self) -> list[RelayPartialTFCAddress]:
        """Return profile-attributed replacement-account input for migration cards."""
        return [RelayPartialTFCAddress(timestamp, partial_address, profile_address)
                for timestamp, partial_address, profile_address
                in self._drain_queue(self.queues.relay_gui_partial_address_changes)]

    def drain_public_keys(self) -> list[RelayPublicKey]:
        """Return received public keys."""
        public_keys: list[RelayPublicKey] = []
        for timestamp, address, public_key, instruction, profile_address in self._drain_queue(self.queues.relay_gui_public_keys):
            public_keys.append(RelayPublicKey(timestamp, address, public_key, instruction, profile_address))
        return public_keys

    def drain_deleted_public_keys(self) -> list[RelayDeletedPublicKey]:
        """Return public keys removed after a completed MLKEM1024-X448 key exchange."""
        deleted_public_keys: list[RelayDeletedPublicKey] = []
        for timestamp, address, profile_address in self._drain_queue(self.queues.relay_gui_deleted_public_keys):
            deleted_public_keys.append(RelayDeletedPublicKey(timestamp, address, profile_address))
        return deleted_public_keys

    def drain_buffer_key(self) -> list[RelayPublicKey]:
        """Load cached Relay state after Relay receives its BufferKey."""
        # Source supplies runtime settings; keep the GUI's policy values in memory.
        for buffer_key in self._drain_queue(self.queues.relay_gui_buffer_key):
            self.buffer_key = buffer_key

        cached_public_keys: list[RelayPublicKey] = []
        for profile_buffer_keys in self._drain_queue(self.queues.relay_gui_profile_buffer_keys):
            profile_addresses = {profile_pub_key.onion_address for profile_pub_key in profile_buffer_keys}

            self._migration_request_caches  = {address: cache for address, cache in self._migration_request_caches.items()  if address in profile_addresses}
            self._migration_response_caches = {address: cache for address, cache in self._migration_response_caches.items() if address in profile_addresses}
            self._contact_request_caches    = {address: cache for address, cache in self._contact_request_caches.items()    if address in profile_addresses}

            self._deferred_migration_requests  = {identity: request  for identity, request  in self._deferred_migration_requests.items()  if identity[0] in profile_addresses}
            self._deferred_migration_responses = {identity: response for identity, response in self._deferred_migration_responses.items() if identity[0] in profile_addresses}
            self._received_migration_responses = {identity: response for identity, response in self._received_migration_responses.items() if identity[0] in profile_addresses}
            self._migration_requests_sent      = {identity: request  for identity, request  in self._migration_requests_sent.items()      if identity[0] in profile_addresses}
            self._deferred_contact_requests    = {identity: request  for identity, request  in self._deferred_contact_requests.items()    if identity[0] in profile_addresses}

            self._cached_migration_requests     = [request  for request  in self._cached_migration_requests     if request.profile_address  in profile_addresses]
            self._cached_migration_responses    = [response for response in self._cached_migration_responses    if response.profile_address in profile_addresses]
            self._cached_contact_request_replay = [request  for request  in self._cached_contact_request_replay if request.profile_address  in profile_addresses]

            self._contact_request_cache_replayed_profiles.intersection_update(profile_addresses)

            self.profile_pending_keys = {}
            for profile_pub_key, profile_buffer_key in profile_buffer_keys.items():
                self._load_contact_request_cache   (profile_buffer_key, profile_pub_key)
                self._load_migration_request_cache (profile_buffer_key, profile_pub_key)
                self._load_migration_response_cache(profile_buffer_key, profile_pub_key)
                try:
                    pending_keys = PendingKeys(profile_buffer_key,
                                               self.gateway.settings.program_id,
                                               profile_pub_key=profile_pub_key)
                except (CriticalError, ValidationError, OSError, ValueError):
                    continue
                self.profile_pending_keys[profile_pub_key.onion_address] = pending_keys
                for pending_key in pending_keys.get_list_of_pending_keys():
                    if pending_key.record_state is not PendingKeyState.RECEIVED_PUBLIC_KEY:
                        continue
                    cached_public_keys.append(RelayPublicKey(datetime.now(),
                                                             pending_key.address,
                                                             self._pending_public_key_text(pending_key, profile_pub_key.onion_address),
                                                             profile_address=profile_pub_key.onion_address))

        return cached_public_keys

    def remove_cached_contact_request(self,
                                      address         : str,
                                      profile_address : str = '',
                                      ) -> None:
        """Dismiss a cached request and let its sender request again on this profile."""
        identity = profile_address, address
        self._deferred_contact_requests.pop(identity, None)
        self._cached_contact_request_replay = [request for request in self._cached_contact_request_replay
                                               if (request.profile_address, request.address) != identity]
        cache = self._contact_request_caches.get(profile_address)
        try:
            if cache is not None:
                cache.remove_contact_request(address)

            profile_key = OnionPublicKeyProfile.from_onion_address(profile_address)
            contact_key = OnionPublicKeyContact.from_onion_address(address)
        except (CheckInputError, OSError, ValidationError, ValueError):
            return

        self.queues.from_gui_to_crm_dismissed_contact_requests.put((profile_key, contact_key))

    def _load_contact_request_cache(self,
                                    buffer_key      : BufferKey,
                                    profile_pub_key : OnionPublicKeyProfile,
                                    ) -> None:
        """Load one encrypted cache and schedule a single GUI replay."""
        profile_address = profile_pub_key.onion_address
        try:
            cache = RelayContactRequests(buffer_key,
                                         self.launch_arguments.program_id,
                                         profile_pub_key=profile_pub_key)
        except (CheckInputError, CriticalError, ValidationError, OSError, ValueError):
            self._contact_request_caches.pop(profile_address, None)
            self._contact_request_cache_replayed_profiles.discard(profile_address)
            return

        self._contact_request_caches[profile_address] = cache
        deferred = [request for (owner, _address), request in self._deferred_contact_requests.items() if owner == profile_address]
        for request in deferred:
            try:
                cache.add_contact_request(request.timestamp,
                                          request.address,
                                          request.source_address)
            except (CheckInputError, OSError, ValidationError, ValueError):
                continue
            self._deferred_contact_requests.pop((request.profile_address, request.address), None)

        if profile_address in self._contact_request_cache_replayed_profiles:
            return
        self._cached_contact_request_replay.extend(RelayContactRequest(timestamp, address, source_address, profile_address)
                                                   for timestamp, address, source_address in cache.get_list_of_contact_requests())
        self._contact_request_cache_replayed_profiles.add(profile_address)

    def _cache_contact_request(self, request: RelayContactRequest) -> None:
        """Persist one received request now or after its BufferKey arrives."""
        cache = self._contact_request_caches.get(request.profile_address)
        if cache is None:
            self._deferred_contact_requests[(request.profile_address, request.address)] = request
            return
        try:
            cache.add_contact_request(request.timestamp,
                                      request.address,
                                      request.source_address)
        except (CheckInputError, OSError, ValidationError, ValueError):
            return

    @staticmethod
    def _deduplicate_contact_requests(requests: tuple[RelayContactRequest, ...],) -> list[RelayContactRequest]:
        """Keep the newest event for each profile/account card identity."""
        deduplicated: dict[tuple[str, str], RelayContactRequest] = {}
        for request in requests:
            identity = request.profile_address, request.address
            deduplicated.pop(identity, None)
            deduplicated[identity] = request
        return list(deduplicated.values())

    def drain_partial_public_keys(self) -> list[RelayPartialPublicKey]:
        """Return partial public-key input updates."""
        partial_keys: list[RelayPartialPublicKey] = []
        for event in self._drain_queue(self.queues.relay_gui_partial_public_keys):
            partial = self._apply_public_key_input(event)
            if partial is not None:
                partial_keys.append(partial)
        return partial_keys

    def _apply_public_key_input(self, event: RelayPublicKeyInput) -> O[RelayPartialPublicKey]:
        """Reconstruct drafts, rejecting ambiguous prefixes and stale overwrites."""
        datagram = event.datagram
        number   = event.packet_number
        if isinstance(datagram, DatagramRelayPublicKeyEdit):
            identities = [identity for identity in self._public_key_inputs
                          if identity[0][:16] == datagram.profile_prefix
                          and identity[1][:16] == datagram.contact_prefix]
            if len(identities) != 1:
                return None
            identity = identities[0]
            previous = self._public_key_inputs[identity]
            if previous.encoding != datagram.encoding:
                return None
            if number and number <= self._public_key_sync_numbers.get(identity, 0):
                return None

            text    = list(previous.partial_key.ljust(len(self._public_key_input_numbers[identity])))
            numbers = self._public_key_input_numbers[identity]
            for position, character in enumerate(datagram.text.decode('ascii'), start=datagram.offset):
                if not number or number > numbers[position]:
                    text[position]    = character
                    numbers[position] = number

            result = replace(previous, timestamp=datagram.ts, partial_key=''.join(text).rstrip(' '))
        else:
            contact = (datagram.contact_pub_key if isinstance(datagram, DatagramRelayClearPublicKeyInput)
                       else datagram.onion_pub_key_contact)

            identity = datagram.profile_pub_key.public_bytes_raw, contact.public_bytes_raw
            if number and number <= self._public_key_sync_numbers.get(identity, 0):
                return None
            prior = self._public_key_inputs.get(identity)

            length = (CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY
                      if datagram.encoding == PublicKeyEncoding.BASE32
                      else CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)

            text = list(('' if isinstance(datagram, DatagramRelayClearPublicKeyInput)
                         else datagram.partial_key.decode('ascii')).ljust(length))

            numbers = self._public_key_input_numbers.get(identity, [0] * length)
            if prior is not None and prior.encoding != datagram.encoding:
                if number and number <= max(numbers):
                    return None
                numbers = [0] * length
            elif prior is not None:
                # A delayed full snapshot must preserve edits sent after it.
                old_text = prior.partial_key.ljust(length)
                for position in range(length):
                    if number and numbers[position] > number:
                        text[position] = old_text[position]

            self._public_key_input_numbers[identity] = [max(number, old) for old in numbers]
            self._public_key_sync_numbers[identity]  = number

            result = RelayPartialPublicKey(datagram.ts,
                                           contact.onion_address,
                                           ''.join(text).rstrip(' '),
                                           datagram.encoding,
                                           datagram.profile_pub_key.onion_address)

        self._public_key_inputs[identity] = result
        return result

    def drain_fingerprints(self) -> list[RelayFingerprintExport]:
        """Return exported fingerprint print jobs."""
        fingerprints: list[RelayFingerprintExport] = []
        for event in self._drain_queue(self.queues.relay_gui_fingerprints):
            timestamp, user_fingerprint, contact_fingerprint = event
            fingerprints.append(RelayFingerprintExport(timestamp,
                                                       user_fingerprint,
                                                       contact_fingerprint))
        return fingerprints

    def drain_group_events(self) -> list[RelayGroupEvent | RelayGroupDeletion]:
        """Return group-structure updates emitted by Relay workers."""
        events: list[RelayGroupEvent | RelayGroupDeletion] = []
        for event in self._drain_queue(self.queues.relay_gui_group_events):
            events.append(event if isinstance(event, RelayGroupDeletion) else RelayGroupEvent(*event))
        return events

    def drain_group_refresh_events(self) -> list[RelayGroupRefreshEvent]:
        """Return completed group-member-list refresh attempts."""
        events: list[RelayGroupRefreshEvent] = []
        for timestamp, group_id, address, profile_address in self._drain_queue(self.queues.relay_gui_group_refresh_events):
            events.append(RelayGroupRefreshEvent(timestamp, group_id, address, profile_address))
        return events

    def drain_contact_updates(self) -> list[RelayContactUpdate]:
        """Return Relay contact-list updates for group-node coloring."""
        updates: list[RelayContactUpdate] = []
        for command, address, profile_address in self._drain_queue(self.queues.relay_gui_contact_updates):
            updates.append(RelayContactUpdate(command, address, profile_address))
        return updates

    def request_group_member_whois(self, address: str, profile_address: str) -> None:
        """Queue a Relay-to-Receiver request to resolve one known group member."""
        contact_pub_key = OnionPublicKeyContact.from_onion_address(address)
        profile_pub_key = OnionPublicKeyProfile.from_onion_address(profile_address)
        datagram        = DatagramWhoisGroupMember(contact_pub_key, datetime.now(), profile_pub_key)
        self.queues.from_gui_to_rxp_whois_group_members.put(datagram)

    def request_group_id_whois(self, group_id: str, profile_address: str) -> None:
        """Queue a Relay-to-Receiver request to resolve one profile-owned group."""
        parsed_group_id = GroupID.from_string(group_id)
        profile_pub_key = OnionPublicKeyProfile.from_onion_address(profile_address)
        datagram        = DatagramWhoisGroupID(parsed_group_id, datetime.now(), profile_pub_key)
        self.queues.from_gui_to_rxp_whois_group_ids.put(datagram)

    def request_group_deletion(self, group_id: str, profile_address: str) -> None:
        """Ask the group manager to delete the profile's cached group."""
        profile_pub_key = OnionPublicKeyProfile.from_onion_address(profile_address)
        parsed_group_id = GroupID.from_string(group_id)
        self.queues.from_any_to_gmm_group_structures.put(RelayGroupDeletion(profile_pub_key, parsed_group_id))

    def request_group_member_refresh(self,
                                     group_id        : str,
                                     addresses       : tuple[str, ...],
                                     profile_address : str,
                                     ) -> None:
        """Queue Relay client requests to refresh one group from selected contacts."""
        for address in addresses:
            self.queues.from_gui_to_sch_group_member_refresh.put((address,
                                                                  group_id,
                                                                  profile_address))

    def reconnect_onion_service(self) -> None:
        """Request Tor reconnect without shutting down Relay worker processes."""
        self.tor_status = 'Setup   0% - Restarting Tor...'
        self.contact_circuits.clear()
        for profile in self.profiles:
            self.profile_tor_status[profile.address] = self.tor_status
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.RECONNECT)

    def drain_onion_circuits(self) -> bool:
        """Apply the newest complete per-contact circuit snapshot."""
        changed = False
        for snapshot in self._drain_queue(self.queues.relay_gui_onion_circuits):
            contact_snapshot = tuple(item for item in snapshot if isinstance(item, RelayContactCircuits))
            if len(contact_snapshot) != len(snapshot):
                continue
            contact_circuits = {(item.profile_address, item.contact_address): item for item in contact_snapshot}
            changed = changed or contact_circuits != self.contact_circuits
            self.contact_circuits = contact_circuits
        return changed

    @staticmethod
    def _pending_public_key_text(pending_key: PendingKey, profile_address: str = '') -> str:
        """Return Relay GUI public-key text for cached pending key material."""
        x448_public_key = b58decode(pending_key.x448_public_key, public_key=True)
        raw_public_key  = pending_key.ml_kem_key_material[:1] + x448_public_key + pending_key.ml_kem_key_material[1:]
        if profile_address:
            return encode_bound_public_key(raw_public_key,
                                           PublicKeyEncoding.BASE58,
                                           pending_key.address,
                                           profile_address)
        return b58encode(raw_public_key, public_key=True)

    def drain_tor_status(self) -> list[RelayLogEvent]:
        """Return Tor status updates."""
        events: list[RelayLogEvent] = []
        for timestamp, message in self._drain_queue(self.queues.relay_gui_tor_status):
            self.tor_status = message
            events.append(RelayLogEvent(timestamp, message))
        return events

    def drain_address(self) -> bool:
        """Return True when the address display changed."""
        changed = False
        for address, confirmation_code in self._drain_queue(self.queues.relay_gui_address):
            self.address           = address
            self.confirmation_code = confirmation_code if self.setup_confirmation_required else ''
            changed                = True
        return changed

    def drain_profiles(self) -> bool:
        """Apply the newest atomic Relay-safe profile catalog."""
        changed = False
        for snapshot in self._drain_queue(self.queues.relay_gui_profiles):
            shared_confirmation_code = snapshot[0][1] if snapshot else ''
            profiles = tuple(RelayProfile(address,
                                          shared_confirmation_code,
                                          (self.profile_online_status[address]
                                           if address in self.profile_online_status
                                           else online))
                             for address, _confirmation_code, online in snapshot)
            self.profiles = profiles
            addresses     = {profile.address for profile in profiles}
            selected      = self.active_profile_address if self.active_profile_address in addresses else ''
            if not selected and profiles:
                selected = profiles[0].address
            self.select_profile(selected)
            changed = True
        return changed

    def drain_profile_statuses(self) -> bool:
        """Apply profile-attributed online state and status text."""
        changed = False
        for _timestamp, address, online, message in self._drain_queue(self.queues.relay_gui_profile_statuses):
            self.profile_tor_status[address]    = message
            self.profile_online_status[address] = online

            self.profiles = tuple(RelayProfile(profile.address,
                                               profile.confirmation_code,
                                               online if profile.address == address else profile.online)
                                  for profile in self.profiles)

            if address == self.active_profile_address:
                self.tor_status = message
            changed = True
        return changed

    def select_profile(self, address: str) -> bool:
        """Select one Relay profile for address/status presentation only."""
        profile = next((candidate for candidate in self.profiles if candidate.address == address), None)
        if profile is None:
            if address:
                return False
            self.active_profile_address = ''
            self.address = ''
            self.confirmation_code = ''
            return True

        self.active_profile_address = profile.address
        self.address                = profile.address
        self.confirmation_code      = profile.confirmation_code if self.setup_confirmation_required else ''
        self.tor_status             = self.profile_tor_status.get(profile.address,
                                                                  'Online' if profile.online else 'Offline')
        return True

    def drain_confirmation_code_consumed(self) -> bool:
        """Return True once Transmitter has sent data that consumes the confirmation code."""
        consumed = False
        for _timestamp in self._drain_queue(self.queues.relay_gui_confirmation_code_consumed):
            self.setup_confirmation_required = False
            self.confirmation_code = ''
            self.profiles = tuple(RelayProfile(profile.address, '', profile.online)
                                  for profile in self.profiles)
            consumed = True
        return consumed

    def drain_relay_setup_completed(self) -> bool:
        """Reveal the selected confirmation code only for an explicit complete setup batch."""
        # The setup marker and received profile catalog arrive on independent queues.
        # Leave the marker queued until a profile can supply its confirmation code.
        if not self.profiles:
            return False

        completed = False
        for _timestamp in self._drain_queue(self.queues.relay_gui_setup_completed):
            self.setup_confirmation_required = True
            shared_tor_status = self.tor_status
            self.select_profile(self.active_profile_address)
            # Selecting the profile reveals its confirmation code, but the
            # profile's initial online observation must not replace the shared
            # Tor setup progress in the popover.
            self.tor_status = shared_tor_status
            completed       = True
        return completed

    def drain_status_messages(self) -> list[RelayLogEvent]:
        """Return Relay runtime setting status updates."""
        events: list[RelayLogEvent] = []
        for timestamp, message in self._drain_queue(self.queues.relay_gui_status_messages):
            self._apply_status_message(message)
            events.append(RelayLogEvent(timestamp, message))
        return events

    def drain_accent_colors(self) -> list[str]:
        """Return accent color updates sent by Transmitter."""
        colors: list[str] = []
        for color in self._drain_queue(self.queues.relay_gui_accent_colors):
            colors.append(str(color))
        return colors

    def drain_packet_tracking_events(self) -> list[PacketTrackingEvent]:
        """Return packet-tracking events emitted by Relay workers."""
        events = self._drain_queue(self.queues.packet_tracking_events)
        if self.buffer_key is not None:
            for event in events:
                persist_packet_tracking_event(self.launch_arguments.program_id, event, buffer_key=self.buffer_key)
        return events

    def drain_packet_tracking_history_clear(self) -> bool:
        """Consume history clears and discard metadata from earlier queued events."""
        cleared = bool(self._drain_queue(self.queues.packet_tracking_history_clear))
        if cleared:
            clear_packet_history(self.launch_arguments.program_id)
        return cleared

    def drain_process_failures(self) -> list[RelayLogEvent]:
        """Return one GUI log event for each worker process that exits unexpectedly."""
        events: list[RelayLogEvent] = []
        for process in self.process_list:
            if process.pid is None or process.is_alive() or process.name in self._reported_dead_processes:
                continue

            self._reported_dead_processes.add(process.name)
            exitcode = process.exitcode
            if exitcode is None:
                status = 'stopped'
            else:
                status = f'exited with code {exitcode}'
            events.append(RelayLogEvent(datetime.now(), f'Relay worker {process.name} {status}.'))
        return events

    def relay_setting_lines(self) -> list[tuple[str, str]]:
        """Return GUI-visible Relay runtime settings."""
        return [
            ('Resend tracking', 'Enabled'       if self.gateway.settings.require_resends      else 'Disabled'),
            ('Contact requests', 'Enabled'      if self.relay_settings.allow_contact_requests else 'Disabled'),
            ('Relay autoreplay count', str(self.relay_settings.autoreplay_times)),
        ]

    def _apply_status_message(self, message: str) -> None:
        """Update tracked setting state from existing Relay status text."""
        lowered = message.lower()

        if lowered.startswith('resend tracking has been '):
            self.gateway.settings.require_resends = BoolRequireResends('enabled' in lowered)
            self._relay_settings_received = True
            return

        if lowered.startswith('contact requests have been ') or lowered.startswith('contact requests are currently '):
            self.relay_settings.set_allow_contact_requests('enabled' in lowered)
            self._relay_settings_received = True
            return

        if lowered.startswith('relay autoreplay count set to '):
            value = message.rstrip('.').split()[-1]
            try:
                self.relay_settings.set_autoreplay_times(int(value))
            except (ValidationError, ValueError):
                pass
            else:
                self._relay_settings_received = True
            return

        if lowered == 'error correction ratio will change on restart.':
            self.gateway.settings.load_settings()
            return

        if lowered == 'baud rate will change on restart.':
            self.gateway.settings.load_settings()

    @staticmethod
    def _drain_queue(queue: 'Queue[QueueItem]') -> list[QueueItem]:
        """Drain a multiprocessing queue without relying on qsize()."""
        items: list[QueueItem] = []
        while True:
            try:
                items.append(queue.get_nowait())
            except Empty:
                return items

    @staticmethod
    def _stdin_fd() -> IntStdInFD:
        """Return a readable stdin fd for the address diff checker."""
        try:
            return IntStdInFD(sys.stdin.fileno())
        except (OSError, ValueError):
            return IntStdInFD(os.open(os.devnull, os.O_RDONLY))
