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
import time

from collections import deque
from collections.abc import Iterator
from multiprocessing import Queue
from queue import Empty
from typing import Optional as O, TYPE_CHECKING

from src.backend.relay.classify_file import ClassifyFileUpload
from src.backend.relay.gui_events import queue_relay_gui_log
from src.backend.relay.packet_tracking import write_rxp_datagram_with_tracking
from src.common.statics import DatagramTypeHR, TFCSettingKey
from src.common.types_custom import BoolUnitTesting, IntAutoreplayTimes
from src.common.utils.io_replay import clear_packet_cache
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileFragment
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue
    from src.datagrams.tx_rx.message import DatagramIncomingMessage


class IncomingMessageRoundRobin:
    """Buffer incoming messages by contact and return one contact turn at a time."""

    def __init__(self) -> None:
        self._contact_order : 'deque[OnionPublicKeyContact]'                                = deque()
        self._messages      : 'dict[OnionPublicKeyContact, deque[DatagramIncomingMessage]]' = {}

    def load_from_queue(self, source_queue: 'Queue[DatagramIncomingMessage]') -> None:
        """Move at most 100 ready messages into sender-specific FIFO buffers."""
        # Bound contact-controlled work between local-key and command checks.
        for _ in range(100):
            try:
                datagram = source_queue.get_nowait()
            except Empty:
                break
            self.add(datagram)

    def add(self, datagram: 'DatagramIncomingMessage') -> None:
        """Append a datagram while adding a new contact to the turn order once."""
        contact = datagram.pub_key_contact
        if contact not in self._messages:
            self._messages[contact] = deque()
            self._contact_order.append(contact)
        self._messages[contact].append(datagram)

    def get_next(self) -> 'O[DatagramIncomingMessage]':
        """Return one message and rotate its contact behind the other senders."""
        if not self._contact_order:
            return None

        contact  = self._contact_order.popleft()
        messages = self._messages[contact]
        datagram = messages.popleft()

        if messages:
            self._contact_order.append(contact)
        else:
            del self._messages[contact]

        return datagram


def process_dst_outgoing(queues       : 'RelayQueue',
                         gateway      : 'Gateway',
                         unit_testing : BoolUnitTesting = BoolUnitTesting(False)
                         ) -> None:
    """Process that sends received datagrams to Receiver Program on Destination Computer.

    The priority order of packets is
        1. Local keys (required for receiving any command)
        2. Commands (Might include EXIT/WIPE)
        3. Messages
        4. Classified file commits, cancellations, and fragments
        5. Multicasted files
        6. Group membership notifications

    Prioritization prevents contact-based DoS of commands on Receiver Program.
    Incoming messages retain per-contact FIFO order and rotate contacts after
    each datagram sent to the Receiver Program.
    """
    local_key_queue          = queues.from_txp_to_rxp_datagram_local_key
    command_queue            = queues.from_txp_to_rxp_datagram_command
    contact_status_queue     = queues.from_cli_to_rxp_contact_online_statuses
    profile_status_queue     = queues.from_onion_to_rxp_profile_statuses
    whois_group_member_queue = queues.from_gui_to_rxp_whois_group_members
    whois_group_id_queue     = queues.from_gui_to_rxp_whois_group_ids
    group_notification_queue = queues.from_gmm_to_rxp_group_notifications
    outgoing_message_queue   = queues.from_sxy_to_rxp_datagram_messages
    incoming_message_queue   = queues.from_cli_to_rxp_datagram_messages
    file_mc_queue            = queues.from_cli_to_rxp_datagram_file_mcast
    settings_queue           = queues.relay_runtime_settings_to_dst
    incoming_messages        = IncomingMessageRoundRobin()

    security_intercept_enabled = (os.environ.get('TFC_E2E_SECURITY_INTERCEPT') == '1'
                                  and bool(getattr(gateway.settings, 'local_testing_mode', False)))

    pending_file_fragments : deque[DatagramFileMulticastFragment]                            = deque()
    classify_fragments     : Iterator[DatagramClassifyCommit | DatagramClassifyFileFragment] = iter(())

    autoreplay_times = IntAutoreplayTimes(1)

    while True:
        try:
            while queues.from_gwd_to_dst_buffer_key.qsize():
                gateway.buffer_key = queues.from_gwd_to_dst_buffer_key.get()

            while settings_queue.qsize():

                settings_key, value = settings_queue.get()

                if settings_key == TFCSettingKey.AUTOREPLAY_TIMES: autoreplay_times = IntAutoreplayTimes(int(value))

            if local_key_queue.qsize() > 0:
                local_key_datagram = local_key_queue.get()
                gateway.write_local_key(local_key_datagram)
                message = f"{DatagramTypeHR.LOCAL_KEY:<9} {'to':<4} Receiver Program"
                queue_relay_gui_log(queues, message, local_key_datagram.ts)
                continue

            if gateway.buffer_key is None:
                time.sleep(0.01)
                continue

            if command_queue.qsize() > 0:
                command_datagram = command_queue.get()
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 command_datagram,
                                                 autoreplay_times)
                message = f"{command_datagram.DATAGRAM_TYPE_HR:<9} {'to':<4} Receiver Program"
                queue_relay_gui_log(queues, message, command_datagram.ts)
                continue

            while queues.packet_tracking_history_clear_requests.qsize():
                queues.packet_tracking_history_clear_requests.get()
                clear_packet_cache(gateway.settings.program_id)
                queues.replay_cache_clear.put(True)
                queues.packet_tracking_history_clear.put(True)

            if contact_status_queue.qsize() > 0:
                contact_status_datagram = contact_status_queue.get()
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 contact_status_datagram,
                                                 autoreplay_times)
                continue

            elif profile_status_queue.qsize() > 0:
                profile_status_datagram = profile_status_queue.get()
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 profile_status_datagram,
                                                 autoreplay_times)
                continue

            elif whois_group_member_queue.qsize() > 0:
                whois_datagram = whois_group_member_queue.get()
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 whois_datagram,
                                                 autoreplay_times)
                message = f"{DatagramTypeHR.WHOIS:<9} {'to':<4} Receiver Program"
                queue_relay_gui_log(queues, message, whois_datagram.ts)
                continue

            elif whois_group_id_queue.qsize() > 0:
                whois_group_id_datagram = whois_group_id_queue.get()
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 whois_group_id_datagram,
                                                 autoreplay_times)
                message = f"{DatagramTypeHR.WHOIS:<9} {'to':<4} Receiver Program"
                queue_relay_gui_log(queues, message, whois_group_id_datagram.ts)
                continue

            incoming_messages.load_from_queue(incoming_message_queue)
            if local_key_queue.qsize() > 0 or command_queue.qsize() > 0:
                continue

            incoming_message = incoming_messages.get_next()
            if incoming_message is not None:
                # A security E2E worker may hold one real Tor-delivered encrypted
                # packet, mutate/replay it, then requeue it through this normal
                # write path. Gateway assigns a fresh outer packet number.
                if security_intercept_enabled and queues.e2e_security_hold_next_incoming.qsize() > 0:
                    queues.e2e_security_hold_next_incoming.get()
                    queues.e2e_security_captured_incoming.put(incoming_message)
                    continue
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 incoming_message,
                                                 autoreplay_times)
                continue

            if outgoing_message_queue.qsize() > 0:
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 outgoing_message_queue.get(),
                                                 autoreplay_times)
                continue

            # Replace pending classified fragments when a newer prompt is completed.
            while True:
                try:
                    upload = queues.classify_uploads.get_nowait()
                except Empty:
                    break
                if isinstance(upload, ClassifyFileUpload):
                    classify_fragments = upload.to_fragments()
                else:
                    classify_fragments = iter(())
                    write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                     gateway,
                                                     upload,
                                                     autoreplay_times)
            classify_fragment = next(classify_fragments, None)
            if classify_fragment is not None:
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 classify_fragment,
                                                 autoreplay_times)
                continue

            if pending_file_fragments:
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 pending_file_fragments.popleft(),
                                                 autoreplay_times)
                continue

            elif file_mc_queue.qsize() > 0:
                if os.environ.get('TFC_E2E_FILE_TRACE') == '1':
                    queue_relay_gui_log(queues, 'E2E file found in Receiver queue')

                pending_file_fragments.extend(file_mc_queue.get().to_fragments())

                if os.environ.get('TFC_E2E_FILE_TRACE') == '1':
                    queue_relay_gui_log(queues, f'E2E file sending {len(pending_file_fragments)} fragments')

                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 pending_file_fragments.popleft(),
                                                 autoreplay_times)

                if os.environ.get('TFC_E2E_FILE_TRACE') == '1':
                    queue_relay_gui_log(queues, 'E2E first file fragment sent to Receiver')
                continue

            elif group_notification_queue.qsize() > 0:
                write_rxp_datagram_with_tracking(queues.packet_tracking_events,
                                                 gateway,
                                                 group_notification_queue.get(),
                                                 autoreplay_times)
                continue

            else:
                time.sleep(0.01)

            if unit_testing and queues.unit_test.qsize() > 0:
                break

        except (EOFError, KeyboardInterrupt):
            pass
