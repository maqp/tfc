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

import random
import threading
import time

from queue import Empty
from typing import Optional as O, TYPE_CHECKING

from src.backend.transmitter.queue_packet.queue_packet import TM_NOISE_BATCH_ID
from src.backend.transmitter.sender.packet_tracking import (
    metadata_for_tx_datagram,
    record_initial_send,
    resend_cached_packets_with_tracking,
    traffic_masking_tracking_context,
    unpack_command_queue_data,
    unpack_relay_datagram_queue_data,
)
from src.backend.transmitter.sender.sender_normal import apply_sender_mode, get_latest_sender_mode, process_key_mgmt_command
from src.backend.transmitter.sender.shared import monitor_proxy, send_command, send_message
from src.common.entities.assembly_packet import MessageAssemblyPacket
from src.common.exceptions import ignored, SoftError
from src.common.statics import CTDelayType, Delay
from src.common.types_custom import FloatTMDelay
from src.common.utils.io_replay import should_cache_gateway_packets

if TYPE_CHECKING:
    from multiprocessing.queues import Queue
    from types import TracebackType

    from src.common.entities.contact import Contact
    from src.common.gateway.gateway import Gateway
    from src.common.queues import TxQueue
    from src.common.types_compound import CommandPacketQueueData, TrafficMaskingMessageQueueData
    from src.common.types_custom import BoolTrafficMasking
    from src.database.db_keys import KeyStore
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_settings import Settings


def traffic_masking_sender(queues       : 'TxQueue',
                           settings     : 'Settings',
                           gateway      : 'Gateway',
                           key_store    : 'KeyStore',
                           local_key_db : 'LocalKeyDB',
                           ) -> 'Settings':
    """Run Transmitter Program in traffic masking mode.

    The traffic masking loop loads assembly packets from a set of queues.
    As Python's multiprocessing lacks priority queues, several queues are
    prioritized based on their status.

    Files are only transmitted when messages are not being output: This
    is because file transmission is usually very slow and the user might
    need to send messages in the meantime. Command datagrams are output
    from Source Computer between each message datagram. The frequency in
    output allows commands to take effect as soon as possible but this
    unfortunately slows down message/file delivery by half. Each contact
    in the window is cycled in order.

    When this loop is active, making changes to the recipient list is
    prevented to protect the user from accidentally revealing the use of
    TFC.

    The traffic is masked the following way: If both m_queue and f_queue
    are empty, a noise assembly packet is loaded from np_queue. If no
    command packet is available in c_queue, a noise command packet is
    loaded from nc_queue. Both noise queues are filled by independent
    processes that ensure both noise queues always have packets to
    output.

    TFC does its best to hide the assembly packet loading times and
    encryption duration by using constant time context manager with
    CSPRNG spawned jitter, constant time queue status lookup and constant
    time XChaCha20 cipher. However, since TFC is written in a high-level
    language, it is impossible to guarantee Source Computer never
    reveals to Networked Computer when the user operates the Source
    Computer.
    """
    ws_queue  = queues.tm_recipient_list
    m_queue   = queues.tm_message_packet
    f_queue   = queues.tm_file_packet
    c_queue   = queues.tm_command_packet
    np_queue  = queues.tm_noise_packet
    nc_queue  = queues.tm_noise_command
    rp_queue  = queues.relay_packet
    rs_queue  = queues.resend_packet_numbers
    log_queue = queues.log_packet
    sm_queue  = queues.sender_mode
    su_queue  = queues.sender_setting_update

    while True:
        with ignored(EOFError, KeyboardInterrupt, SoftError):
            while su_queue.qsize():
                key, value = su_queue.get()
                settings.set_setting_value(key, value)

            process_key_mgmt_command(queues, key_store, local_key_db)

            mode = get_latest_sender_mode(sm_queue)
            if mode is not None:
                apply_sender_mode(settings, mode)
                if not settings.traffic_masking:
                    return settings

            try:
                window_contacts: list['Contact'] = ws_queue.get_nowait()
            except Empty:
                time.sleep(0.01)
                continue
            break

    while True:
        with ignored(EOFError, KeyboardInterrupt, SoftError):
            while su_queue.qsize():
                key, value = su_queue.get()
                settings.set_setting_value(key, value)

            process_key_mgmt_command(queues, key_store, local_key_db)

            mode_settings = switch_to_normal_mode(settings, sm_queue, (m_queue, f_queue, c_queue))
            if mode_settings is not None:
                return mode_settings

            cache_packet = should_cache_gateway_packets(settings.require_resends,
                                                        settings.autoreplay_times)

            if rs_queue.qsize():
                resend_cached_packets_with_tracking(queues.packet_tracking_events, gateway, rs_queue.get())
                continue

            # Load message/file assembly packet.
            with HideRunTime(settings, duration=FloatTMDelay(Delay.TRAFFIC_MASKING_QUEUE_CHECK_DELAY.value)):

                # Choosing element from list is constant time.
                #
                #         First queue we evaluate: if m_queue has data                  Second to evaluate. If m_queue
                #         in it, False is evaluated as 0, and we load                   has no data but f_queue has, the
                #         the first nested list. At that point we load                  False is evaluated as 0 meaning
                #         from m_queue regardless of f_queue state.                     f_queue (True as 1 and np_queue)
                #                                                 |                     |
                #                                                 v                     v
                queue = [[m_queue, m_queue], [f_queue, np_queue]][m_queue.qsize() == 0][f_queue.qsize() == 0]

                # Every queue returns the same fields: 256-byte packet, two
                # logging flags, batch ID, packet index/count, tracking contexts,
                # and the encoded creation timestamp and deletion deadline.
                # The selected queue can be drained by input-side cancellation
                # between qsize evaluation and get; in that case, send noise.
                try:
                    queue_data = queue.get_nowait()
                except Empty:
                    queue_data = np_queue.get()
                assembly_packet, log_messages, log_as_ph = queue_data[:3]
                if not isinstance(assembly_packet, MessageAssemblyPacket):
                    raise SoftError('Traffic-masking queue yielded a non-message assembly packet.')

            timestamp = queue_data[7]
            delete_at = queue_data[8]

            batch_acknowledged = False
            for index, contact in enumerate(window_contacts, start=1):
                # Message/file assembly packet to window contact.
                with HideRunTime(settings, delay_type=CTDelayType.TRAFFIC_MASKING):
                    # Real payloads carry one tracking context per recipient,
                    # while noise does not. Keep the resulting lookup cost
                    # inside the same timing envelope as encryption/output.
                    packet_metadata, packet_correlation_id = traffic_masking_tracking_context(
                        queue_data,
                        contact.onion_pub_key)
                    send_message(key_store,
                                 gateway,
                                 log_queue,
                                 assembly_packet,
                                 contact.profile_pub_key,
                                 contact.onion_pub_key,
                                 timestamp,
                                 delete_at,
                                 log_messages,
                                 log_as_ph,
                                 settings.autoreplay_times,
                                 cache_packet                   = cache_packet,
                                 packet_tracking_queue          = queues.packet_tracking_events,
                                 packet_tracking_metadata       = packet_metadata,
                                 packet_tracking_correlation_id = packet_correlation_id)

                    if not batch_acknowledged:
                        acknowledge_no_longer_cancelable_batch(queue_data, queues)
                        batch_acknowledged = True

                # The queues can be empty while this packet still needs to reach the rest of the group.
                if index == len(window_contacts):
                    mode_settings = switch_to_normal_mode(settings, sm_queue, (m_queue, f_queue, c_queue))
                    if mode_settings is not None:
                        return mode_settings

                # Send a command between each assembly packet for each contact.
                with HideRunTime(settings, delay_type=CTDelayType.TRAFFIC_MASKING):

                    command_queue_data = nc_queue.get() if c_queue.qsize() == 0 else c_queue.get()
                    command, command_metadata, command_correlation_id = unpack_command_queue_data(command_queue_data)

                    send_command(local_key_db,
                                 gateway,
                                 command,
                                 settings.autoreplay_times,
                                 cache_packet                   = cache_packet,
                                 packet_tracking_queue          = queues.packet_tracking_events,
                                 packet_tracking_metadata       = command_metadata,
                                 packet_tracking_correlation_id = command_correlation_id)

                    # Relay packets are in practice only EXIT and
                    # WIPE signals so we consume any immediately.
                    while rp_queue.qsize() != 0:
                        datagram, metadata, correlation_id = unpack_relay_datagram_queue_data(rp_queue.get())
                        packet_number                      = gateway.write(datagram, cache_packet=cache_packet)
                        record_initial_send(queues.packet_tracking_events,
                                            gateway,
                                            packet_number,
                                            settings.autoreplay_times,
                                            metadata       = metadata or metadata_for_tx_datagram(datagram),
                                            correlation_id = correlation_id)

                    monitor_proxy(queues, gateway)

            mode_settings = switch_to_normal_mode(settings, sm_queue, (m_queue, f_queue, c_queue))
            if mode_settings is not None:
                return mode_settings

    raise RuntimeError('Broke out of loop')


def switch_to_normal_mode(settings       : 'Settings',
                          sm_queue       : 'Queue[BoolTrafficMasking]',
                          pending_queues : 'tuple[Queue[TrafficMaskingMessageQueueData] | Queue[CommandPacketQueueData], ...]'
                          ) -> O['Settings']:
    """Return normal-mode settings once traffic masking can stop safely."""
    if any(queue.qsize() != 0 for queue in pending_queues):
        return None

    mode = get_latest_sender_mode(sm_queue)
    if mode is not None:
        apply_sender_mode(settings, mode)
        if not settings.traffic_masking:
            return settings
    return None


def acknowledge_no_longer_cancelable_batch(queue_data : 'TrafficMaskingMessageQueueData',
                                           queues     : 'TxQueue',
                                           ) -> None:
    """Ack a traffic-masked batch once GUI-side cancellation is no longer possible."""
    if len(queue_data) < 6:
        return

    batch_id, packet_index, packet_count = queue_data[3:6]
    if batch_id == TM_NOISE_BATCH_ID:
        return

    if not isinstance(batch_id, bytes):
        return

    try:
        packet_index_i = int(packet_index)
        packet_count_i = int(packet_count)
    except (TypeError, ValueError):
        return

    final_cancelable_index = max(packet_count_i - 3, 0)
    if packet_index_i == final_cancelable_index:
        queues.tm_no_longer_cancelable.put(batch_id)


class HideRunTime:
    """Runtime hiding time context manager.

    By joining a thread that sleeps for a longer time than it takes for
    the function to run, this context manager hides the actual running
    time of the function.

    Note that random.SystemRandom() uses the Kernel CSPRNG (/dev/urandom),
    not Python's weak PRNG based on Mersenne Twister:
        https://docs.python.org/2/library/random.html#random.SystemRandom
    """

    def __init__(self,
                 settings   : O['Settings'] = None,
                 delay_type : CTDelayType   = CTDelayType.STATIC,
                 duration   : float        = 0.0
                 ) -> None:
        """Create new HideRunTime context manager."""
        self.length : float = duration
        self.timer  : threading.Thread
        if delay_type == CTDelayType.TRAFFIC_MASKING and settings is not None:
            self.length = float(settings.tm_static_delay)
            self.length += random.SystemRandom().uniform(0, float(settings.tm_random_delay))

        elif delay_type == CTDelayType.STATIC:
            self.length = duration

    def __enter__(self) -> None:
        """Start the sleeper thread that enforces the minimum runtime."""
        self.timer = threading.Thread(target=time.sleep, args=(self.length,))
        self.timer.start()

    def __exit__(self,
                 exc_type  : O[type[BaseException]],
                 exc_value : O[BaseException],
                 traceback : O['TracebackType']
                 ) -> None:
        """Wait for the sleeper thread so the block lasts at least `self.length`."""
        self.timer.join()
