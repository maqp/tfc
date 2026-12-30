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
from typing import Optional as O, TYPE_CHECKING

from src.backend.transmitter.sender.packet_tracking import command_to_receiver_metadata, message_to_receiver_metadata, record_initial_send
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.pt_ct import PassthroughFilePT
from src.common.entities.assembly_packet import CommandAssemblyPacket, MessageAssemblyPacket
from src.common.exceptions import CriticalError
from src.common.types_custom import BoolCachePacket, IntAutoreplayTimes
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.message import DatagramOutgoingMessage
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough

if TYPE_CHECKING:
    from src.common.gateway.gateway import Gateway
    from src.common.packet_tracking import PacketTrackingEvent, PacketTrackingMetadata, PacketTrackingSignal
    from src.common.queues import TxQueue
    from src.common.types_compound import LogQueueData
    from src.common.types_custom import BoolLogAsPlaceHolder, BoolLogMessages, BytesMsgDeleteAt, BytesMsgTimestamp
    from src.database.db_keys import KeyStore
    from src.database.db_local_key import LocalKeyDB


"""
These two functions are critical for Transmitter Program's security.

They need to ensure only encrypted packets are output through the
gateway, and that symmetric keys are never exposed.

The security is handled by following components:
    
    1. We validate the type of the object being encrypted with instance checks.
    2. We use LocalKeyDB and KeyStore objects to encapsulate the encryption keys
       inside name mangled variables, and use the database objects' cryptographic
       services to encrypt the messages and commands. This prevents the functions 
       below from accessing the keys.
    3. We separate sending commands and messages to separate functions to 
       control which services are available in the send-phase function.
    4. In Gateway object, we use type checks again to only allow export of the 
       encrypted command, Passthrough file and message datagrams through
       dedicated methods gateway.write_command and gateway.write_message, that
       are only used here.
"""

def send_command(local_key_db                   : 'LocalKeyDB',
                 gateway                        : 'Gateway',
                 assembly_packet                : 'CommandAssemblyPacket | PassthroughFilePT',
                 autoreplay_times               : IntAutoreplayTimes                                     = IntAutoreplayTimes(1),
                 cache_packet                   : BoolCachePacket                                        = BoolCachePacket(False),
                 packet_tracking_queue          : 'O[Queue[PacketTrackingEvent | PacketTrackingSignal]]' = None,
                 packet_tracking_metadata       : 'O[PacketTrackingMetadata]'                            = None,
                 packet_tracking_correlation_id : O[bytes]                                               = None,
                 ) -> None:
    """Encrypt and send one local command or Passthrough file."""
    datagram: DatagramReceiverCommand | DatagramFilePassthrough
    if isinstance(assembly_packet, CommandAssemblyPacket):
        header_ct, command_ct = local_key_db.encrypt_and_sign_command(assembly_packet)
        datagram              = DatagramReceiverCommand(header_ct, command_ct)
    elif isinstance(assembly_packet, PassthroughFilePT):
        header_ct, file_ct = local_key_db.encrypt_passthrough_file(assembly_packet)
        datagram           = DatagramFilePassthrough(header_ct, file_ct)
    else:
        raise CriticalError('Received packet was not CommandAssemblyPacket')

    cache_packet  = BoolCachePacket(cache_packet or autoreplay_times > 1)
    packet_number = gateway.write_command(datagram, cache_packet=cache_packet)
    record_initial_send(packet_tracking_queue,
                        gateway,
                        packet_number,
                        autoreplay_times,
                        metadata       = packet_tracking_metadata or command_to_receiver_metadata(),
                        correlation_id = packet_tracking_correlation_id)


def send_message(key_store                      : 'KeyStore',
                 gateway                        : 'Gateway',
                 log_queue                      : 'Queue[LogQueueData]',
                 assembly_packet                : 'MessageAssemblyPacket',
                 profile_pub_key                : OnionPublicKeyProfile,
                 contact_pub_key                : OnionPublicKeyContact,
                 timestamp                      : 'BytesMsgTimestamp',
                 delete_at                      : 'BytesMsgDeleteAt',
                 log_messages                   : 'BoolLogMessages',
                 log_as_ph                      : 'BoolLogAsPlaceHolder',
                 autoreplay_times               : IntAutoreplayTimes                                     = IntAutoreplayTimes(1),
                 cache_packet                   : BoolCachePacket                                        = BoolCachePacket(False),
                 packet_tracking_queue          : 'O[Queue[PacketTrackingEvent | PacketTrackingSignal]]' = None,
                 packet_tracking_metadata       : 'O[PacketTrackingMetadata]'                            = None,
                 packet_tracking_correlation_id : O[bytes]                                               = None,
                 ) -> None:
    """Encrypt and send assembly packet."""
    if not isinstance(assembly_packet, MessageAssemblyPacket):
        raise CriticalError('Received assembly packet was not MessageAssemblyPacket')
    if not isinstance(profile_pub_key, OnionPublicKeyProfile):
        raise CriticalError('Received profile key was invalid.')
    if not isinstance(contact_pub_key, OnionPublicKeyContact):
        raise CriticalError('Received contact key was invalid.')

    message_header_ct, message_payload_ct = key_store.encrypt_and_sign_message(assembly_packet,
                                                                              contact_pub_key,
                                                                              profile_pub_key)
    message_datagram = DatagramOutgoingMessage(profile_pub_key,
                                               contact_pub_key,
                                               message_header_ct,
                                               message_payload_ct)
    cache_packet  = BoolCachePacket(cache_packet or autoreplay_times > 1)
    packet_number = gateway.write_message(message_datagram, cache_packet=cache_packet)
    record_initial_send(packet_tracking_queue,
                        gateway,
                        packet_number,
                        autoreplay_times,
                        metadata       = (packet_tracking_metadata or message_to_receiver_metadata(assembly_packet, contact_pub_key)),
                        correlation_id = packet_tracking_correlation_id)

    log_queue.put((profile_pub_key, contact_pub_key, assembly_packet, log_messages, log_as_ph, timestamp, delete_at))


def monitor_proxy(queues: 'TxQueue', gateway: 'Gateway') -> None:
    """Process monitor proxy.

    This function ensures sender process has adequate time to deliver
    the exit / wipe signal to Relay/Receiver Program, before Transmitter
    Program itself runs the command in process monitor.
    """
    mp_queue = queues.to_monitor_proxy

    if mp_queue.qsize():
        monitor_signal = mp_queue.get()

        time.sleep(gateway.settings.local_testing_mode * 0.1)
        time.sleep(gateway.settings.data_diode_sockets * 1.5)

        queues.to_process_monitor.put(monitor_signal)
