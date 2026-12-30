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

import time

from datetime import datetime
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.relay.entities import RelayMigrationRequest
from src.backend.relay.gui_events import queue_relay_gui_log
from src.backend.relay.server.write_to_server_buffer_file import write_to_server_buffer_file
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.exceptions import ignored, SoftError
from src.common.types_custom import BoolUnitTesting
from src.datagrams.tx_rp.group_management.group_msg import DatagramGroupMessage

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.queues import RelayQueue
    from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
    from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
    from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
    from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
    from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
    from src.datagrams.tx_rx.message import DatagramOutgoingMessage


class ProfileScopedDatagram(Protocol):
    """Datagram interface required to select a profile-specific buffer key."""

    @property
    def profile_pub_key(self) -> O[OnionPublicKeyProfile]:
        """Return the profile that owns this datagram, when present."""


def _buffer_key_for_datagram(datagram            : ProfileScopedDatagram,
                             profile_buffer_keys : dict[OnionPublicKeyProfile, 'BufferKey'],
                             ) -> 'BufferKey':
    """Select cache encryption by the datagram's owning profile."""
    profile_pub_key = datagram.profile_pub_key
    if profile_pub_key is None:
        raise ValueError('Outgoing Relay datagram has no profile.')
    try:
        return profile_buffer_keys[profile_pub_key]
    except KeyError as exc:
        raise ValueError('Outgoing Relay datagram referenced an unknown profile.') from exc


def process_server_proxy(queues    : 'RelayQueue',
                         unit_test : BoolUnitTesting = BoolUnitTesting(False)
                         ) -> None:
    """Process that forwards outgoing datagrams from their queues to server in priority."""
    public_key_queue         = queues.from_txp_to_sxy_outgoing_x448_public_keys
    group_mgmt_invite_queue  = queues.from_txp_to_srv_datagram_group_mgmt_invite
    group_mgmt_join_queue    = queues.from_txp_to_srv_datagram_group_mgmt_join
    group_mgmt_add_queue     = queues.from_txp_to_srv_datagram_group_mgmt_add
    group_mgmt_rem_queue     = queues.from_txp_to_srv_datagram_group_mgmt_rem
    group_mgmt_exit_queue    = queues.from_txp_to_srv_datagram_group_mgmt_exit
    contact_card_queue       = queues.from_txp_to_srv_datagram_contact_cards
    migration_request_queue  = queues.from_txp_to_srv_datagram_migration_requests
    migration_response_queue = queues.from_txp_to_srv_datagram_migration_responses
    message_queue            = queues.from_txp_to_sxy_datagram_messages
    file_mcast_queue         = queues.from_txp_to_sxy_datagram_file_mcast

    profile_buffer_keys: O[dict[OnionPublicKeyProfile, BufferKey]] = None

    while True:
        # Hold the lock from dequeue through storage and Receiver forwarding.
        # Removal must prune queues and delete buffers after any active write.
        with ignored(EOFError, KeyboardInterrupt), queues.server_buffer_lock:
            while queues.from_onion_to_sxy_profile_buffer_keys.qsize() > 0:
                profile_buffer_keys = queues.from_onion_to_sxy_profile_buffer_keys.get()

            # Onion Service startup publishes keys asynchronously. Leave outgoing
            # packets queued until that first snapshot establishes profile ownership.
            if profile_buffer_keys is None:
                time.sleep(0.01)
                if unit_test:
                    break
                continue

            if public_key_queue.qsize() > 0:
                public_key_datagram = public_key_queue.get()
                handle_outgoing_public_key_datagram(
                    _buffer_key_for_datagram(public_key_datagram, profile_buffer_keys),
                    public_key_datagram,
                    queues)
                continue

            elif group_mgmt_invite_queue.qsize() > 0:
                group_datagram: DatagramGroupMessage = group_mgmt_invite_queue.get()
                handle_outgoing_group_mgmt_datagram(_buffer_key_for_datagram(group_datagram, profile_buffer_keys), group_datagram, queues)
                continue

            elif group_mgmt_join_queue.qsize() > 0:
                group_datagram = group_mgmt_join_queue.get()
                handle_outgoing_group_mgmt_datagram(_buffer_key_for_datagram(group_datagram, profile_buffer_keys), group_datagram, queues)
                continue

            elif group_mgmt_add_queue.qsize() > 0:
                group_datagram = group_mgmt_add_queue.get()
                handle_outgoing_group_mgmt_datagram(_buffer_key_for_datagram(group_datagram, profile_buffer_keys), group_datagram, queues)
                continue

            elif group_mgmt_rem_queue.qsize() > 0:
                group_datagram = group_mgmt_rem_queue.get()
                handle_outgoing_group_mgmt_datagram(_buffer_key_for_datagram(group_datagram, profile_buffer_keys), group_datagram, queues)
                continue

            elif group_mgmt_exit_queue.qsize() > 0:
                group_datagram = group_mgmt_exit_queue.get()
                handle_outgoing_group_mgmt_datagram(_buffer_key_for_datagram(group_datagram, profile_buffer_keys), group_datagram, queues)
                continue

            elif contact_card_queue.qsize() > 0:
                contact_card_datagram = contact_card_queue.get()
                handle_outgoing_contact_card_datagram(
                    _buffer_key_for_datagram(contact_card_datagram, profile_buffer_keys),
                    contact_card_datagram,
                    queues)
                continue

            elif migration_request_queue.qsize() > 0:
                migration_request = migration_request_queue.get()
                handle_outgoing_migration_request(_buffer_key_for_datagram(migration_request, profile_buffer_keys),
                                                   migration_request,
                                                   queues)
                continue

            elif migration_response_queue.qsize() > 0:
                migration_response = migration_response_queue.get()
                store_migration_response(queues,
                                          _buffer_key_for_datagram(migration_response, profile_buffer_keys),
                                          migration_response)
                continue

            elif message_queue.qsize() > 0:
                message_datagram = message_queue.get()
                handle_outgoing_message_datagram(_buffer_key_for_datagram(message_datagram, profile_buffer_keys), message_datagram, queues)
                continue

            elif file_mcast_queue.qsize() > 0:
                file_datagram = file_mcast_queue.get()
                handle_outgoing_mc_file_datagram(_buffer_key_for_datagram(file_datagram, profile_buffer_keys), file_datagram, queues)
                continue

            time.sleep(0.01)
            if unit_test:
                break


def handle_outgoing_public_key_datagram(buffer_key : 'BufferKey',
                                        datagram   : 'DatagramHybridPublicKey',
                                        queues     : 'RelayQueue',
                                        ) -> None:
    """Store an outgoing public-key line for the contact."""
    write_to_server_buffer_file(datagram, datagram.pub_key_contact, buffer_key, queues)


def handle_outgoing_group_mgmt_datagram(buffer_key : 'BufferKey',
                                        datagram   : 'DatagramGroupMessage',
                                        queues     : 'RelayQueue',
                                        ) -> None:
    """Handle outgoing group management message datagrams."""
    write_to_server_buffer_file(datagram, datagram.pub_key_contact, buffer_key, queues)


def handle_outgoing_contact_card_datagram(buffer_key : 'BufferKey',
                                          datagram   : 'DatagramRelayContactCard',
                                          queues     : 'RelayQueue',
                                          ) -> None:
    """Handle outgoing contact-card datagrams."""
    write_to_server_buffer_file(datagram, datagram.pub_key_contact, buffer_key, queues)


def handle_outgoing_migration_request(buffer_key : 'BufferKey',
                                      datagram   : 'DatagramMigrationRequest',
                                      queues     : 'RelayQueue',
                                      ) -> None:
    """Store the public migration notice in the selected contact's server buffer."""
    write_to_server_buffer_file(datagram, datagram.pub_key_contact, buffer_key, queues)


def store_migration_response(queues     : 'RelayQueue',
                             buffer_key : 'BufferKey',
                             datagram   : 'DatagramMigrationResponse',
                             ) -> None:
    """\
    Store the response before showing the local Relay confirmation code.

    Publish the code once the copy addressed to the migrating user's new
    profile is durable. That is the route they can still use after the old
    address is retired. A failed write withholds the code so Transmitter's
    existing resend action can retry the response.
    """
    try:
        write_to_server_buffer_file(datagram, datagram.pub_key_contact, buffer_key, queues)
    except (OSError, SoftError):
        queue_relay_gui_log(queues, 'Could not save outgoing migration response.', datetime.now())
        return

    code = datagram.confirmation_code
    if datagram.pub_key_contact == datagram.new_address and code is not None:
        queues.relay_gui_migration_requests.put(RelayMigrationRequest(
            datagram.ts, datagram.existing_address.onion_address, datagram.new_address.onion_address,
            datagram.profile_pub_key.onion_address, code))


def handle_outgoing_message_datagram(buffer_key : 'BufferKey',
                                     datagram   : 'DatagramOutgoingMessage',
                                     queues     : 'RelayQueue',
                                     ) -> None:
    """Store an outgoing message line and forward the copy to Receiver."""
    write_to_server_buffer_file(datagram, datagram.pub_key_contact, buffer_key, queues)
    queues.from_sxy_to_rxp_datagram_messages.put(datagram)


def handle_outgoing_mc_file_datagram(buffer_key : 'BufferKey',
                                     datagram   : 'DatagramFileMulticast',
                                     queues     : 'RelayQueue',
                                     ) -> None:
    """Store the outgoing multicast file once for each intended recipient."""
    for onion_pub_key in datagram.recipient_pub_keys:
        write_to_server_buffer_file(datagram, onion_pub_key, buffer_key, queues)
