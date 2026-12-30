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

from multiprocessing import Queue
from queue import Empty
from typing import Optional as O, TYPE_CHECKING

from src.backend.transmitter.sender.packet_tracking import (
    metadata_for_tx_datagram,
    record_initial_send,
    resend_cached_packets_with_tracking,
    unpack_command_queue_data,
    unpack_relay_datagram_queue_data,
    unpack_standard_message_queue_data,
)
from src.backend.transmitter.sender.public_key_input import PublicKeyInputSender, PublicKeyInputUpdate
from src.backend.transmitter.sender.shared import monitor_proxy, send_command, send_message
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.packet_tracking import PacketTrackingSignal
from src.common.types_custom import BoolCachePacket, BoolTrafficMasking
from src.common.utils.io_replay import clear_packet_cache, should_cache_gateway_packets
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey

if TYPE_CHECKING:
    from src.common.gateway.gateway import Gateway
    from src.common.queues import TxQueue
    from src.common.types_compound import NormalSenderMsgBuffer, ReplaySettingUpdate
    from src.common.types_custom import IntAutoreplayTimes
    from src.database.db_keys import KeyStore
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_settings import Settings


def normal_sender(queues       : 'TxQueue',
                  settings     : 'Settings',
                  gateway      : 'Gateway',
                  key_store    : 'KeyStore',
                  local_key_db : 'LocalKeyDB',
                  m_buffer     : 'NormalSenderMsgBuffer'
                  ) -> tuple['Settings', 'NormalSenderMsgBuffer']:
    """Run Transmitter program in standard send mode.

    The standard sender loop loads assembly packets from a set of queues.
    As Python's multiprocessing lacks priority queues, several queues are
    prioritized based on their status:

    KEY_MANAGEMENT_QUEUE has the highest priority. This is to ensure the
    no queued message/command is encrypted with expired keyset.

    COMMAND_PACKET_QUEUE has the second-highest priority, to ensure
    commands are issued swiftly to Receiver program. Some commands like
    screen clearing might need to be issued quickly.

    RELAY_PACKET_QUEUE has third-highest priority. These are still
    commands but since Relay Program does not handle sensitive data,
    issuing commands to that devices does not take priority.

    Buffered messages have fourth-highest priority. This ensures that if
    for whatever reason the keyset is removed, buffered messages do not
    get lost. Packets are loaded from the buffer in FIFO basis ensuring
    packets arrive to the recipient in order.

    MESSAGE_PACKET_QUEUE has fifth-highest priority. Any buffered
    messages need to arrive earlier, thus new messages must be
    prioritized after the buffered ones.

    SENDER_MODE_QUEUE has sixth-highest priority. This prevents outgoing
    packets from being left in the queues used by this loop. This queue
    returns the requested sender mode for `process_sender()`, which then
    switches to `traffic_masking_sender()` when needed.

    Along with settings, this function returns the m_buffer status so that
    assembly packets that could not have been sent due to missing key
    can be output later. That is, if the user resumes standard sender mode
    and adds new keys for the contact.
    """
    km_queue = queues.key_store_mgmt
    lm_queue = queues.local_key_mgmt
    c_queue  = queues.command_packet
    rp_queue = queues.relay_packet
    sm_queue = queues.sender_mode
    su_queue = queues.sender_setting_update
    m_queue  = queues.message_packet

    public_key_input = PublicKeyInputSender()

    while True:
        try:
            process_sender_setting_updates(    settings, su_queue)

            cache_packet = should_cache_gateway_packets(settings.require_resends,
                                                        settings.autoreplay_times,
                                                        manual_resends=True)

            process_key_mgmt_command(           queues, key_store, local_key_db)
            process_command(                    queues,            local_key_db, gateway, settings.autoreplay_times, cache_packet)
            process_relay_packets(              queues,                          gateway, public_key_input, settings.autoreplay_times, cache_packet)
            process_packet_history_clear(       queues,                          gateway)
            process_resend_packets(             queues,                          gateway)
            process_buffered_messages(m_buffer, queues, key_store,               gateway, settings.autoreplay_times, cache_packet)
            process_new_message(      m_buffer, queues, key_store,               gateway, settings.autoreplay_times, cache_packet)

            # If traffic masking has been enabled, switch send mode when all queues are empty.
            if not public_key_input.pending and all(q.qsize() == 0 for q in (km_queue, lm_queue, c_queue, rp_queue, m_queue)):
                mode = get_latest_sender_mode(sm_queue)
                if mode is not None:
                    apply_sender_mode(settings, mode)
                    if settings.traffic_masking:
                        return settings, m_buffer

            time.sleep(0.01)

        except (EOFError, KeyboardInterrupt, SoftError):
            pass


def get_latest_sender_mode(sm_queue: 'Queue[BoolTrafficMasking]') -> O[BoolTrafficMasking]:
    """Return the latest queued sender mode, if one exists."""
    mode: O[BoolTrafficMasking] = None
    while True:
        try:
            mode = sm_queue.get_nowait()
        except Empty:
            return mode


def apply_sender_mode(settings: 'Settings', mode: BoolTrafficMasking) -> None:
    """Apply the requested sender mode to this process-local settings object."""
    settings.traffic_masking = BoolTrafficMasking(bool(mode))


def process_key_mgmt_command(queues       : 'TxQueue',
                             key_store    : 'KeyStore',
                             local_key_db : 'LocalKeyDB'
                             ) -> None:
    """Process key management command."""
    km_queue = queues.key_store_mgmt
    lm_queue = queues.local_key_mgmt

    processed = False

    if km_queue.qsize():
        key_store.manage(queues, km_queue.get())
        processed = True

    if lm_queue.qsize():
        local_key_db.manage(queues, lm_queue.get())
        processed = True

    if processed:
        raise SoftError('Key management command processing complete.', output=False)


def process_sender_setting_updates(settings     : 'Settings',
                                   update_queue : 'Queue[ReplaySettingUpdate]'
                                   ) -> None:
    """Apply runtime sender setting updates."""
    while update_queue.qsize():
        key, value = update_queue.get()
        settings.set_setting_value(key, value)


def process_command(queues           : 'TxQueue',
                    local_key_db     : 'LocalKeyDB',
                    gateway          : 'Gateway',
                    autoreplay_times : 'IntAutoreplayTimes',
                    cache_packet     : BoolCachePacket,
                    ) -> None:
    """Process command."""
    c_queue = queues.command_packet

    if c_queue.qsize():
        command, metadata, correlation_id = unpack_command_queue_data(c_queue.get())

        if local_key_db.has_keyset:
            send_command(local_key_db,
                         gateway,
                         command,
                         autoreplay_times,
                         cache_packet                   = cache_packet,
                         packet_tracking_queue          = queues.packet_tracking_events,
                         packet_tracking_metadata       = metadata,
                         packet_tracking_correlation_id = correlation_id)
        raise SoftError('Command processing complete.', output=False)


def process_relay_packets(queues           : 'TxQueue',
                          gateway          : 'Gateway',
                          public_key_input : PublicKeyInputSender,
                          autoreplay_times : 'IntAutoreplayTimes',
                          cache_packet     : BoolCachePacket,
                          ) -> None:
    """Send one Relay packet, batching draft changes accumulated during I/O."""
    item = public_key_input.take(queues.relay_packet)
    if item is not None:
        update = item if isinstance(item, PublicKeyInputUpdate) else None
        if update is not None:
            prepared = public_key_input.prepare(update)
            if prepared is None:
                raise SoftError('Public-key input unchanged.', output=False)
            item = prepared

        datagram, metadata, correlation_id = unpack_relay_datagram_queue_data(item)

        # Sensitive keys are not cached on disk
        if isinstance(datagram, DatagramReceiverLocalKey):
            gateway.write_local_key(datagram)
        elif isinstance(datagram, DatagramRelayBufferKey):
            gateway.write(datagram)
        else:
            cache_packet  = BoolCachePacket(cache_packet or autoreplay_times > 1)
            packet_number = gateway.write(datagram, cache_packet=cache_packet)
            if update is not None:
                public_key_input.complete(update)
            public_key_input.forget(datagram)
            record_initial_send(queues.packet_tracking_events, gateway, packet_number, autoreplay_times,
                                metadata       = metadata or metadata_for_tx_datagram(datagram),
                                correlation_id = correlation_id)
        monitor_proxy(queues, gateway)
        raise SoftError('Relay packet processing complete.', output=False)


def process_packet_history_clear(queues  : 'TxQueue',
                                 gateway : 'Gateway',
                                 ) -> None:
    """Clear Transmitter history and caches after sending the remote clear commands."""
    clear_queue = queues.packet_tracking_history_clear_requests
    if not clear_queue.qsize() or queues.command_packet.qsize() or queues.relay_packet.qsize():
        return

    clear_queue.get()
    clear_packet_cache(gateway.settings.program_id)
    queues.packet_tracking_events.put(PacketTrackingSignal.CLEAR_HISTORY)


def process_resend_packets(queues  : 'TxQueue',
                           gateway : 'Gateway'
                           ) -> None:
    """Resend cached packet numbers requested by the user."""
    resend_queue = queues.resend_packet_numbers

    if resend_queue.qsize():
        resend_cached_packets_with_tracking(queues.packet_tracking_events, gateway, resend_queue.get())
        raise SoftError('Packet resend processing complete.', output=False)


def process_buffered_messages(m_buffer         : 'NormalSenderMsgBuffer',
                              queues           : 'TxQueue',
                              key_store        : 'KeyStore',
                              gateway          : 'Gateway',
                              autoreplay_times : 'IntAutoreplayTimes',
                              cache_packet     : BoolCachePacket,
                              ) -> None:
    """Process messages cached in `m_buffer`."""
    log_queue = queues.log_packet

    for window_uid in m_buffer:
        if not m_buffer[window_uid]:
            continue
        queue_data = m_buffer[window_uid][0]
        _, profile_pub_key, contact_pub_key, _, _, _, _, _, _, _ = unpack_standard_message_queue_data(queue_data)
        if key_store.has_keyset(contact_pub_key, profile_pub_key):
            (assembly_packet, profile_pub_key, contact_pub_key, log_messages, log_as_ph,
             _, metadata, correlation_id, timestamp, delete_at) = (
                unpack_standard_message_queue_data(m_buffer[window_uid].pop(0))
            )
            send_message(key_store,
                         gateway,
                         log_queue,
                         assembly_packet,
                         profile_pub_key,
                         contact_pub_key,
                         timestamp,
                         delete_at,
                         log_messages,
                         log_as_ph,
                         autoreplay_times,
                         cache_packet                   = cache_packet,
                         packet_tracking_queue          = queues.packet_tracking_events,
                         packet_tracking_metadata       = metadata,
                         packet_tracking_correlation_id = correlation_id)
            raise SoftError('Buffered message processing complete.', output=False)


def process_new_message(m_buffer         : 'NormalSenderMsgBuffer',
                        queues           : 'TxQueue',
                        key_store        : 'KeyStore',
                        gateway          : 'Gateway',
                        autoreplay_times : 'IntAutoreplayTimes',
                        cache_packet     : BoolCachePacket,
                        ) -> None:
    """Process new message in message queue."""
    m_queue   = queues.message_packet
    log_queue = queues.log_packet

    if m_queue.qsize():
        queue_data = m_queue.get()
        (assembly_packet, profile_pub_key, contact_pub_key, log_messages, log_as_ph,
         window_uid_bytes, metadata, correlation_id, timestamp, delete_at) = (
            unpack_standard_message_queue_data(queue_data)
        )
        window_uid = WindowUID(bytes(window_uid_bytes))

        if key_store.has_keyset(contact_pub_key, profile_pub_key):
            send_message(key_store,
                         gateway,
                         log_queue,
                         assembly_packet,
                         profile_pub_key,
                         contact_pub_key,
                         timestamp,
                         delete_at,
                         log_messages,
                         log_as_ph,
                         autoreplay_times,
                         cache_packet                   = cache_packet,
                         packet_tracking_queue          = queues.packet_tracking_events,
                         packet_tracking_metadata       = metadata,
                         packet_tracking_correlation_id = correlation_id)
        else:
            m_buffer.setdefault(window_uid, []).append(queue_data)

        raise SoftError('New message processing complete.', output=False)
