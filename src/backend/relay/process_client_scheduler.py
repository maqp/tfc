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
import secrets
import signal
import time

from multiprocessing import active_children, Process, Queue
from typing import Optional as O, TYPE_CHECKING, TypeAlias, TypedDict

from src.backend.relay.gui_events import queue_relay_gui_group_refresh_event, queue_relay_gui_log
from src.backend.relay.process_client import process_client
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ignored, ValidationError
from src.common.statics import QueueSignal
from src.common.types_custom import BoolIsPending, BoolUnitTesting, IntPortNumberTor
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue


ClientRoute : TypeAlias = tuple[OnionPublicKeyProfile, OnionPublicKeyContact]
ProcDict    : TypeAlias = dict[ClientRoute, tuple[Process, 'Queue[str]']]


class _ClientKwargs(TypedDict, total=False):
    """Forward the optional test port and confirmation-only client role."""

    e2e_test_port_number : int
    migration_only       : bool


def process_client_scheduler(queues               : 'RelayQueue',
                             gateway              : 'Gateway',
                             unit_testing         : BoolUnitTesting = BoolUnitTesting(False),
                             e2e_test_port_number : O[int] = None,
                             ) -> None:
    """Manage `client` processes."""
    proc_dict  : ProcDict      = dict()
    e2e_kwargs : _ClientKwargs = {}

    blocked_routes   : set[ClientRoute] = set()
    migration_routes : set[ClientRoute] = set()

    profile_url_token_keys: dict[OnionPublicKeyProfile, X448PrivKey] = {}
    if e2e_test_port_number is not None:
        e2e_kwargs['e2e_test_port_number'] = e2e_test_port_number

    def stop_clients_on_signal(_signum: int, _frame: object) -> None:
        """Stop and reap contact clients before their scheduler exits."""
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            # Include clients still starting or retiring outside proc_dict.
            processes = active_children()
            for process in processes:
                process.terminate()

            deadline = time.monotonic() + 1.0
            for process in processes:
                process.join(timeout=max(0.0, deadline - time.monotonic()))
            for process in processes:
                if process.is_alive():
                    process.kill()
            for process in processes:
                process.join(timeout=1.0)
        finally:
            # Do not run multiprocessing's unbounded atexit joins.
            os._exit(0)

    if not unit_testing:
        signal.signal(signal.SIGTERM, stop_clients_on_signal)

    # Wait for Tor port from `onion_service` process.
    while True:
        with ignored(EOFError, KeyboardInterrupt):
            while queues.from_tor_to_sch_client_tor_data.qsize() == 0:
                time.sleep(0.1)
            tor_port, _onion_addr_user = queues.from_tor_to_sch_client_tor_data.get()
            break

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            while queues.from_txp_to_cli_buffer_key.qsize() == 0:
                time.sleep(0.1)
            buffer_key = queues.from_txp_to_cli_buffer_key.get()
            break

    while True:
        with ignored(EOFError, KeyboardInterrupt):

            while (queues.from_rec_to_sch_client_contact_mgmt_commands.qsize() == 0
                   and queues.from_gui_to_sch_group_member_refresh.qsize() == 0):
                time.sleep(0.1)

            process_group_member_refresh_requests(queues, proc_dict)

            if queues.from_rec_to_sch_client_contact_mgmt_commands.qsize() == 0:
                if unit_testing and queues.unit_test.qsize() != 0:
                    break
                continue

            contact_mgmt_command = queues.from_rec_to_sch_client_contact_mgmt_commands.get()
            if isinstance(contact_mgmt_command, dict):
                profile_url_token_keys = contact_mgmt_command
                if (unit_testing and queues.unit_test.qsize() != 0
                        and queues.from_rec_to_sch_client_contact_mgmt_commands.qsize() == 0):
                    break
                continue
            if isinstance(contact_mgmt_command, DatagramBlockContact):
                set_contact_blocked(queues, proc_dict, blocked_routes, contact_mgmt_command)
                if unit_testing and queues.unit_test.qsize() != 0:
                    break
                continue

            (command, onion_pub_keys, is_pending_contact, use_user_pubkey_and_contact_ct,
             profile_pub_key, command_buffer_key, migration_only) = contact_mgmt_command

            # Profile resume and key-exchange completion must not restart blocked clients.
            if command in (QueueSignal.RP_ADD_CONTACT_HEADER, QueueSignal.RP_PROMOTE_CONTACT_HEADER):
                onion_pub_keys = [contact for contact in onion_pub_keys
                                  if (profile_pub_key, contact) not in blocked_routes]
                url_token_private_key = profile_url_token_keys[profile_pub_key]

            if command == QueueSignal.RP_ADD_CONTACT_HEADER:
                for contact in onion_pub_keys:
                    route: ClientRoute = (profile_pub_key, contact)
                    if route in proc_dict and migration_only != (route in migration_routes):
                        remove_client_process(proc_dict, [contact], profile_pub_key=profile_pub_key)
                    if migration_only:
                        migration_routes.add(route)
                    else:
                        migration_routes.discard(route)
                client_kwargs = e2e_kwargs.copy()
                if migration_only:
                    client_kwargs['migration_only'] = True
                add_new_client_process(queues, gateway, tor_port, proc_dict, profile_pub_key,
                                       onion_pub_keys, is_pending_contact, url_token_private_key, buffer_key,
                                       use_user_pubkey_and_contact_ct,
                                       command_buffer_key=command_buffer_key,
                                       **client_kwargs)

            elif command == QueueSignal.RP_REMOVE_CONTACT_HEADER:
                remove_client_process(proc_dict, onion_pub_keys, profile_pub_key, queues)
                for contact in onion_pub_keys:
                    route = (profile_pub_key, contact)
                    if route in migration_routes:
                        migration_routes.discard(route)
                        queues.from_cli_to_onion_url_tokens.put((profile_pub_key, contact, None))

            elif command == QueueSignal.RP_MIGRATE_CONTACT_HEADER:
                remove_client_process(proc_dict, onion_pub_keys, profile_pub_key, queues, migrated=True)
                # Revoke after the old client stops so it cannot republish its token.
                for contact in onion_pub_keys:
                    queues.from_cli_to_onion_url_tokens.put((profile_pub_key, contact, None))

            elif command == QueueSignal.RP_PROMOTE_CONTACT_HEADER:
                # A completed exchange changes the client's network role. Keep
                # contact removal feedback reserved for actual contact deletion.
                for onion_pub_key in onion_pub_keys:
                    remove_client_process(proc_dict, [onion_pub_key], profile_pub_key=profile_pub_key)
                    queue_relay_gui_log(queues, f'Restarting connection to {onion_pub_key.short_address} after key exchange')
                add_new_client_process(queues, gateway, tor_port, proc_dict, profile_pub_key,
                                       onion_pub_keys, BoolIsPending(False), url_token_private_key, buffer_key,
                                       command_buffer_key=command_buffer_key,
                                       **e2e_kwargs)

            if unit_testing and queues.unit_test.qsize() != 0:
                break


def set_contact_blocked(queues         : 'RelayQueue',
                        proc_dict      : ProcDict,
                        blocked_routes : set[ClientRoute],
                        datagram       : DatagramBlockContact,
                        ) -> None:
    """Stop blocked clients before revoking their last published URL token."""
    route: ClientRoute = (datagram.profile_pub_key, datagram.onion_pub_key)
    if datagram.is_blocked == (route in blocked_routes):
        return

    if datagram.is_blocked:
        blocked_routes.add(route)
        remove_client_process(proc_dict, [datagram.onion_pub_key], profile_pub_key=datagram.profile_pub_key)
        # A retiring client cannot publish another token after it has been reaped.
        queues.from_cli_to_onion_url_tokens.put((datagram.profile_pub_key, datagram.onion_pub_key, None))
    else:
        blocked_routes.discard(route)

    action = 'Blocked' if datagram.is_blocked else 'Unblocked'
    queue_relay_gui_log(queues, f'{action} {datagram.onion_pub_key.short_address}')


def add_new_client_process(queues                         : 'RelayQueue',
                           gateway                        : 'Gateway',
                           tor_port                       : IntPortNumberTor,
                           proc_dict                      : ProcDict,
                           profile_pub_key                : OnionPublicKeyProfile,
                           onion_pub_keys                 : list['OnionPublicKeyContact'],
                           is_pending_contact             : BoolIsPending,
                           url_token_private_key          : X448PrivKey,
                           buffer_key                     : 'BufferKey',
                           use_user_pubkey_and_contact_ct : O[bool]        = None,
                           command_buffer_key             : 'O[BufferKey]' = None,
                           e2e_test_port_number           : O[int]         = None,
                           migration_only                 : bool           = False,
                           ) -> None:
    """Add new client process."""
    for onion_pub_key in onion_pub_keys:
        client_route: ClientRoute = (profile_pub_key, onion_pub_key)

        if client_route in proc_dict:
            if not is_pending_contact:
                continue

            remove_client_process(proc_dict, [onion_pub_key], profile_pub_key, queues)

        pub_key_user       = profile_pub_key if is_pending_contact else None
        accept_public_keys = bool(is_pending_contact)

        group_member_request_queue: 'Queue[str]' = Queue()

        selected_buffer_key = command_buffer_key or buffer_key
        socks_username      = secrets.token_urlsafe(18)
        socks_password      = secrets.token_urlsafe(18)
        queues.from_sch_to_onion_socks_auth.put((socks_username,
                                                 profile_pub_key.onion_address,
                                                 onion_pub_key.onion_address))

        args = (queues, gateway, pub_key_user, onion_pub_key, url_token_private_key, tor_port, selected_buffer_key,
                BoolUnitTesting(False), use_user_pubkey_and_contact_ct, accept_public_keys,
                group_member_request_queue, profile_pub_key, socks_username, socks_password,
                e2e_test_port_number)

        process = Process(target=process_client, args=args + (True,) if migration_only else args)
        proc_dict[client_route] = (process, group_member_request_queue)
        process.start()


def remove_client_process(proc_dict       : ProcDict,
                          onion_pub_keys  : list['OnionPublicKeyContact'],
                          profile_pub_key : OnionPublicKeyProfile,
                          queues          : 'O[RelayQueue]' = None,
                          *,
                          migrated        : bool                    = False,
                          ) -> None:
    """Remove client processes and distinguish migration from contact deletion."""
    for onion_pub_key in onion_pub_keys:
        client_route = (profile_pub_key, onion_pub_key)
        if client_route not in proc_dict:
            continue
        process, _request_queue = proc_dict[client_route]
        process.terminate()

        # Let the retiring client forward its current response before replacement.
        process.join(timeout=10)
        if process.is_alive():
            process.kill()
            process.join(timeout=10)

        proc_dict.pop(client_route)
        action  = 'Migrated' if migrated else 'Removed'
        message = f'{action} {onion_pub_key.short_address}'
        if queues is not None:
            queue_relay_gui_log(queues, message)


def process_group_member_refresh_requests(queues    : 'RelayQueue',
                                          proc_dict : ProcDict,
                                          ) -> None:
    """Route GUI group-member-list refresh requests to contact client processes."""
    while queues.from_gui_to_sch_group_member_refresh.qsize() > 0:
        address, group_id, profile_address = queues.from_gui_to_sch_group_member_refresh.get()

        try:
            onion_pub_key = OnionPublicKeyContact.from_onion_address(str(address))
        except (CheckInputError, ValidationError, UnicodeError, ValueError):
            queue_relay_gui_log(queues, f'Ignored invalid group refresh address {address!r}.')
            queue_relay_gui_group_refresh_event(queues,
                                                profile_address,
                                                str(group_id),
                                                str(address))
            continue

        try:
            profile_pub_key = OnionPublicKeyProfile.from_onion_address(profile_address)
        except ValidationError:
            client_state = None
        else:
            client_state = proc_dict.get((profile_pub_key, onion_pub_key))

        if client_state is None:
            queue_relay_gui_log(queues, f'Cannot refresh group {group_id} from {onion_pub_key.short_address}: no client.')
            queue_relay_gui_group_refresh_event(queues,
                                                profile_address,
                                                str(group_id),
                                                onion_pub_key.onion_address)
            continue

        process, group_member_request_queue = client_state

        if not process.is_alive():
            queue_relay_gui_log(queues, f'Cannot refresh group {group_id} from {onion_pub_key.short_address}: client is not running.')
            queue_relay_gui_group_refresh_event(queues,
                                                profile_address,
                                                str(group_id),
                                                onion_pub_key.onion_address)
            continue

        group_member_request_queue.put(str(group_id))
