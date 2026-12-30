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

import base64
import grp
import hashlib
import multiprocessing.connection
import os
import os.path
import signal
import socket
import subprocess
import termios
import time

from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from multiprocessing import Process, Queue, Value
from queue import Empty
from threading import Barrier
from typing import cast, Optional as O, Protocol, TYPE_CHECKING

import serial

from serial.serialutil import SerialException

from src.common.exceptions import CriticalError, graceful_exit, SerialInterfaceError, SoftError
from src.common.gateway.reed_solomon import ReedSolomonError, RSCodec
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.gateway.serial_receive import read_serial_copy, receive_serial_packet, SerialPacketCopy, SerialReceiveHealth
from src.common.statics import DatagramHeader, Delay, FieldLength, NetworkLiterals, ProgramID, QubesLimits, QubesLiterals, SocketNumber
from src.common.utils.io import ensure_dir, read_oldest_buffer_file
from src.common.utils.io_replay import allocate_packet_number, cache_outgoing_packet, load_cached_outgoing_packet, make_numbered_packet
from src.common.utils.strings import separate_trailer
from src.database.db_settings_gateway import GatewaySettings
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.rp_rx.group_notification import DatagramReceiverGroupNotification
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.classify_file_token import DatagramClassifyFileToken
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.close_migration_request import DatagramCloseMigrationRequest
from src.datagrams.tx_rp.command.close_migration_response import DatagramCloseMigrationResponse
from src.datagrams.tx_rp.command.command_security import (
    DatagramRelayCommandClearCiphertextCache,
    DatagramRelayCommandClearPacketHistory,
    DatagramRelayCommandExitTFC,
    DatagramRelayCommandScreenReset,
    DatagramRelayCommandWipeSystem,
)
from src.datagrams.tx_rp.command.contact_address_change import DatagramRelayChangeContactAddress
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from src.datagrams.tx_rp.command.group_structure import DatagramRelayGroupStructure
from src.datagrams.tx_rp.command.hide_migration_ccode import DatagramHideMigrationCCode
from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline, DatagramRelayTakeProfileOffline
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete, DatagramRelaySetupConfirmation
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles
from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
from src.datagrams.tx_rp.declassify_file import DatagramDeclassifyFile
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address import DatagramRelayDiffComparisonAddress
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from src.datagrams.tx_rp.diff_comparison.diff_comparison_public_key import DatagramRelayDiffComparisonPublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rp.group_management.group_msg_add_rem import DatagramGroupAddMember, DatagramGroupRemMember
from src.datagrams.tx_rp.group_management.group_msg_flat import DatagramGroupExit, DatagramGroupInvite, DatagramGroupJoin
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from multiprocessing import sharedctypes

    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.gateway.serial_receive import SerialPacketDelivery
    from src.common.launch_args import LaunchArgumentsRelay, LaunchArgumentsTCB
    from src.database.db_settings import Settings
    from src.datagrams.datagram import Datagram
    JSONDict = dict[str, int|bool|str]


class LocalTestConnection(Protocol):
    """Common interface returned by multiprocessing socket transports."""

    def send(self, obj: object) -> None:
        """Send one picklable object."""
        ...

    def recv(self) -> bytes:
        """Receive one byte-string packet."""
        ...

    def close(self) -> None:
        """Close this process's connection handle."""
        ...


def serial_open_failure_message() -> str:
    """Suggest a restart only when this process lacks the installer's serial group."""
    active_groups = set(os.getgroups()) | {os.getegid()}
    # Match the installer's dialout-first choice, with uucp for distributions
    # that use it instead. Account membership alone does not activate a group
    # in an already running login session.
    for name in ('dialout', 'uucp'):
        try:
            serial_group = grp.getgrnam(name).gr_gid
        except KeyError:
            continue
        return (SerialInterfaceError.DISCONNECTED if serial_group in active_groups
                else SerialInterfaceError.OPEN_FAILED)
    return SerialInterfaceError.DISCONNECTED


def is_local_key_packet(packet: bytes, *, qubes: bool = False) -> bool:
    """Recognize bootstrap framing before inferring counters from a corrupt packet."""
    if qubes:
        try:
            packet = base64.b85decode(packet)
        except ValueError:
            return False

    return packet[:FieldLength.DATAGRAM_HEADER] == DatagramHeader.LOCAL_KEY


def is_relay_buffer_key_packet(packet: bytes, *, qubes: bool = False) -> bool:
    """Recognize unnumbered Relay bootstrap keys, including Qubes wire framing."""
    if qubes:
        try:
            packet = base64.b85decode(packet)
        except ValueError:
            return False

    return packet[:FieldLength.DATAGRAM_HEADER] == DatagramHeader.RELAY_BUFFER_KEY


class Gateway:
    """\
    Gateway object is a wrapper for interfaces that connect
    Source/Destination Computer with the Networked Computer.
    """

    def __init__(self, launch_arguments: 'LaunchArgumentsTCB|LaunchArgumentsRelay') -> None:
        """Create a new Gateway object."""
        self.settings = GatewaySettings(launch_arguments)

        self.buffer_key: O['BufferKey'] = None

        self.tx_serial : O[serial.Serial]       = None
        self.rx_serial : O[serial.Serial]       = None
        self.rx_socket : O[LocalTestConnection] = None
        self.tx_socket : O[LocalTestConnection] = None

        self.serial_outputs: O[dict[SerialInterfaceSettings, O[serial.Serial]]] = None

        self.dead_interface_notification_delay_s = Value('i', 600)
        self.dead_interface_packet_thld          = Value('i', 10)

        self.serial_health_events: Queue[tuple[str, str, bool]] = Queue()

        self.serial_failure_counts : dict[str, int] = {}
        self.serial_failed_ports   : set[str]       = set()
        self.serial_send_successes : set[str]       = set()

        self.local_test_input  = launch_arguments.local_test_input
        self.local_test_output = launch_arguments.local_test_output

        self.local_outputs: dict[str, LocalTestConnection] = {}

        self.test_run = launch_arguments.test_run
        # This queue crosses fork boundaries; no GUI object is passed to a worker.
        self.serial_events: Queue[tuple[str, str]] = Queue()
        self._serial_connected_once = False
        self._reported_serial_error = ''

        self.rs = RSCodec(2 * self.settings.session_serial_error_correction)

        # Set True when the serial interface is initially found so that
        # further interface searches know to announce disconnection.
        self.init_found = False

        if self.local_test_input is not None or self.local_test_output is not None:
            pass  # Socket readers and writers connect after application startup.

        elif self.settings.local_testing_mode:
            if self.settings.program_id in [ProgramID.TX, ProgramID.RP]:
                self.client_establish_socket()
            if self.settings.program_id in [ProgramID.RP, ProgramID.RX]:
                self.server_establish_socket()

        elif not self.settings.qubes and not self.test_run:
            if self.settings.program_id == ProgramID.RX and self.settings.serial_interfaces:
                pass  # Configured readers open their own ports after process startup.
            elif self.settings.program_id in (ProgramID.TX, ProgramID.RP) and self.settings.serial_interfaces:
                self.establish_serial_outputs()
            else:
                self.establish_serial()
                assert self.tx_serial is not None
                # Treat the automatically selected adapter as a configurable lane too.
                interface = SerialInterfaceSettings(str(self.tx_serial.port), '', True)
                self.settings.serial_interfaces = [interface]
                if self.settings.program_id in (ProgramID.TX, ProgramID.RP):
                    outputs: dict[SerialInterfaceSettings, O[serial.Serial]] = {interface: self.tx_serial}
                    self.serial_outputs = outputs

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Transmitter Program API                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def write_command(self, datagram: DatagramReceiverCommand | DatagramFilePassthrough, *, cache_packet: bool = False) -> int:
        """Write an encrypted local command or Passthrough file to the serial interface."""
        if not isinstance(datagram, (DatagramReceiverCommand, DatagramFilePassthrough)):
            raise CriticalError(f'Invalid command datagram {type(datagram)}')

        return self.__write(datagram.to_txp_rep_bytes(), cache_packet=cache_packet)

    def write_message(self, datagram: DatagramOutgoingMessage, *, cache_packet: bool = False) -> int:
        """Write a command datagram to the serial interface."""
        if not isinstance(datagram, DatagramOutgoingMessage):
            raise CriticalError(f'Invalid message datagram {type(datagram)}')

        return self.__write(datagram.to_txp_rep_bytes(), cache_packet=cache_packet)

    def write(self, datagram: 'Datagram', *, cache_packet: bool = False) -> int:
        """Write a datagram, returning zero for an unnumbered Buffer-key bootstrap."""
        valid_datagrams = (
            # Pre-encrypted datagrams to contact's Receiver Program
            DatagramFileMulticast,

            # Datagrams to contact's Relay Program
            DatagramHybridPublicKey,
            DatagramGroupInvite,
            DatagramGroupJoin,
            DatagramGroupExit,
            DatagramGroupAddMember,
            DatagramGroupRemMember,
            DatagramRelayContactCard,
            DatagramMigrationRequest,
            DatagramMigrationResponse,

            # Datagrams to user's Relay Program
            DatagramDeclassifyFile,
            DatagramClassifyFileToken,
            DatagramRelayBufferKey,
            DatagramRelayChangeSetting,
            DatagramRelayRuntimeSettings,
            DatagramRelayCommandClearCiphertextCache,
            DatagramRelayCommandClearPacketHistory,
            DatagramRelayCommandScreenReset,
            DatagramRelayCommandExitTFC,
            DatagramRelayCommandWipeSystem,
            DatagramRelaySetupProfiles,
            DatagramRelayBringProfileOnline,
            DatagramRelayTakeProfileOffline,
            DatagramRelaySetupConfirmation,
            DatagramRelaySetupComplete,
            DatagramRelayAddContact,
            DatagramRelayRemoveContact,
            DatagramBlockContact,
            DatagramRelayChangeContactAddress,
            DatagramCloseMigrationResponse,
            DatagramHideMigrationCCode,
            DatagramCloseMigrationRequest,
            DatagramRelayDeletePublicKey,
            DatagramRelayClearPublicKeyInput,
            DatagramRelayExportFingerprints,
            DatagramRelayGroupStructure,
            DatagramSetAccentColor,
            DatagramRelayDiffComparisonAddress,
            DatagramRelayDiffComparisonAddressChange,
            DatagramRelayDiffComparisonPublicKey,
            DatagramRelayPartialTFCAddress,
            DatagramRelayPartialMLKEM1024X448PublicKey,
            DatagramRelayPublicKeyEdit)

        if not isinstance(datagram, valid_datagrams):
            raise CriticalError(f'Invalid datagram {type(datagram)}')

        if isinstance(datagram, DatagramRelayBufferKey):
            self.__send_packet(datagram.to_txp_rep_bytes())
            return 0  # Override packet number.

        return self.__write(datagram.to_txp_rep_bytes(), cache_packet=cache_packet)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Relay Program API                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def write_rxp_datagram(self,
                           datagram : (DatagramReceiverCommand
                                       | DatagramFilePassthrough
                                       | DatagramContactOnlineStatus
                                       | DatagramProfileOnlineStatus
                                       | DatagramWhoisGroupMember
                                       | DatagramWhoisGroupID
                                       | DatagramReceiverGroupNotification
                                       | DatagramIncomingMessage
                                       | DatagramOutgoingMessage
                                       | DatagramFileMulticast
                                       | DatagramFileMulticastFragment
                                       | DatagramClassifyCommit
                                       | DatagramClassifyFileCancel
                                       | DatagramClassifyFileFragment),
                           ) -> bytes:
        """Send and return a numbered Relay packet for its in-memory repeat burst."""
        valid_datagrams = (DatagramReceiverCommand,
                           DatagramFilePassthrough,
                           DatagramContactOnlineStatus,
                           DatagramProfileOnlineStatus,
                           DatagramWhoisGroupMember,
                           DatagramWhoisGroupID,
                           DatagramReceiverGroupNotification,
                           DatagramIncomingMessage,
                           DatagramOutgoingMessage,
                           DatagramFileMulticast,
                           DatagramFileMulticastFragment,
                           DatagramClassifyCommit,
                           DatagramClassifyFileCancel,
                           DatagramClassifyFileFragment)

        if not isinstance(datagram, valid_datagrams):
            raise SoftError(f'Invalid datagram type {type(datagram)}')

        packet_number = allocate_packet_number(self.settings.program_id, self.buffer_key)
        packet        = make_numbered_packet(packet_number, datagram.to_rep_rxp_bytes())
        self.__send_packet(packet)
        return packet

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                 Read/Write                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def write_local_key(self, datagram: DatagramReceiverLocalKey) -> None:
        """Send bootstrap key material without packet counters or replay caching."""
        if not isinstance(datagram, DatagramReceiverLocalKey):
            raise CriticalError(f'Invalid local key datagram {type(datagram)}')

        self.__send_packet(datagram.to_txp_rep_bytes())

    def __write(self, orig_packet: bytes, *, cache_packet: bool = False) -> int:
        """Number a packet and output it via socket/serial interface.

        The packet counter is prepended before the Reed-Solomon
        framing is applied so resends reuse the exact same numbered payload.
        """
        packet_number = allocate_packet_number(self.settings.program_id, self.buffer_key)
        packet = make_numbered_packet(packet_number, orig_packet)

        if cache_packet:
            cache_outgoing_packet(self.settings.program_id, packet_number, packet, self.buffer_key)

        self.__send_packet(packet)
        return packet_number

    def resend_cached_packet(self, packet_number: int) -> None:
        """Resend a cached numbered packet without changing its counter."""
        packet = load_cached_outgoing_packet(self.settings.program_id, packet_number, self.buffer_key)
        self.__send_packet(packet)

    def send_numbered_packet(self, packet: bytes, *, finish: bool = True) -> None:
        """Send unchanged numbered bytes; defer health addressing during a repeat burst."""
        self.__send_packet(packet)
        if finish:
            self.finish_serial_send()

    def __send_packet(self, packet: bytes) -> None:
        """Add error correction data and output a packet.

        After outputting the packet via serial, sleep long enough to
        trigger the Rx-side timeout timer, or if local testing is
        enabled, add slight delay to simulate that introduced by the
        serial interface.
        """
        packet_ec = self.add_error_correction(packet)

        if self.local_test_output is not None:
            self.send_local_copies(packet_ec)

        elif self.settings.local_testing_mode and self.tx_socket is not None:
            try:
                self.tx_socket.send(packet_ec)
                time.sleep(Delay.LOCAL_TESTING_PACKET_DELAY)
            except (BrokenPipeError, EOFError, OSError):
                self.tx_socket = None
                self.client_establish_socket()
                self.__send_packet(packet)

        elif self.settings.qubes:
            self.send_over_qrexec(packet_ec)

        elif self.serial_outputs is not None:
            self.send_serial_copies(packet_ec)
            if is_local_key_packet(packet) or is_relay_buffer_key_packet(packet):
                self.finish_serial_send()

        elif self.tx_serial is not None:
            try:
                self.tx_serial.write(packet_ec)
                self.tx_serial.flush()
                time.sleep(self.settings.tx_inter_packet_delay)
            except (SerialException, OSError):
                self._report_serial_error(SerialInterfaceError.DISCONNECTED)
                self.establish_serial()
                self.__send_packet(packet)


    def read(self) -> bytes:
        """Read data via socket/qr-exec/serial interface."""
        if self.settings.local_testing_mode: return self.read_socket()
        if self.settings.qubes:              return self.read_qubes_buffer_file()
        else:                                return self.read_serial()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Serial Interface                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def establish_serial_output(self,
                                interface : 'SerialInterfaceSettings',
                                ) -> serial.Serial:
        """Open one configured output with the shared baud rate and timeout zero.

        Leave open failures to the lane writer so other lanes can continue.
        """
        # PyCharm includes both platform-specific Serial classes in the constructor type.
        # noinspection PyTypeChecker
        return serial.Serial(interface.serial_interface, self.settings.session_serial_baudrate,
                             timeout=0, write_timeout=Delay.SERIAL_WRITE_TIMEOUT_MARGIN)


    def close_serial_outputs(self) -> None:
        """Close this process's configured output descriptors and clear aliases."""
        outputs = self.serial_outputs
        if outputs is None:
            return
        self.serial_outputs = None
        self.tx_serial      = self.rx_serial = None
        for port in outputs.values():
            if port is None:
                continue
            try:
                port.close()
            except (SerialException, OSError, termios.error):
                pass


    def establish_serial_outputs(self) -> None:
        """Open enabled configured outputs, closing partial startup on failure."""
        outputs: dict[SerialInterfaceSettings, O[serial.Serial]] = {}
        self.serial_outputs = outputs

        all_opened = False
        try:
            for interface in self.settings.serial_interfaces:
                if interface.enabled:
                    try:
                        outputs[interface] = self.establish_serial_output(interface)
                    except (SerialException, OSError):
                        outputs[interface] = None
            all_opened = True
        finally:
            if not all_opened:
                self.close_serial_outputs()

        self.tx_serial = self.rx_serial = next((port for port in outputs.values() if port is not None), None)
        self._serial_connected_once = bool(outputs)


    def write_serial_copy(self,
                          interface : 'SerialInterfaceSettings',
                          port      : O[serial.Serial],
                          packet    : bytes,
                          start     : Barrier,
                          ) -> O[serial.Serial]:
        """Write one framed copy after all output threads are ready.

        Allow wire transmission time plus one second for writing and draining.
        Wait at least one frame's wire time after queuing it: USB adapters can
        report an empty driver queue while their UART still transmits bytes.
        The caller's inter-packet idle interval must follow that transmission.
        Do not use tcdrain/flush: it can block indefinitely on faulty hardware.
        A failed lane is reopened on the next transmission, independently of
        healthy lanes. Never leave an old packet queued for a later send.
        """
        start.wait()
        try:
            if port is None:
                port = self.establish_serial_output(interface)

            transmission_time = len(packet) * 10 / self.settings.session_serial_baudrate
            timeout           = transmission_time + Delay.SERIAL_WRITE_TIMEOUT_MARGIN

            deadline           = time.monotonic() + timeout
            port.write_timeout = timeout
            if port.write(packet) != len(packet):
                raise SerialException('Incomplete serial write.')
            time.sleep(transmission_time)
            while port.out_waiting:
                if time.monotonic() >= deadline:
                    raise SerialException('Serial output did not drain before its deadline.')
                time.sleep(0.001)
            return port
        except (SerialException, OSError, termios.error):
            if port is not None:
                try:
                    port.reset_output_buffer()
                except (SerialException, OSError, termios.error):
                    pass
                try:
                    port.close()
                except (SerialException, OSError, termios.error):
                    pass
            return None


    def send_serial_copies(self, packet: bytes) -> None:
        """Send the same framed bytes concurrently through all configured outputs.

        Create threads only during a send, after application process startup.
        Release writes together, wait for every flush, then apply one shared
        inter-packet delay. Abort the gate if thread startup is interrupted.
        """
        if self.settings.refresh_serial_interfaces():
            self.refresh_serial_outputs()
        outputs = self.serial_outputs
        if not outputs:
            return

        start = Barrier(len(outputs))

        pending: dict[SerialInterfaceSettings, Future[O[serial.Serial]]] = {}
        with ThreadPoolExecutor(max_workers=len(outputs)) as workers:
            all_submitted = False
            try:
                for interface, port in outputs.items():
                    pending[interface] = workers.submit(self.write_serial_copy, interface, port, packet, start)
                all_submitted = True
            finally:
                if not all_submitted:
                    start.abort()
            for interface, future in pending.items():
                port = future.result()
                outputs[interface] = port
                if port is not None:
                    self.serial_send_successes.add(interface.serial_interface)
        self.tx_serial = self.rx_serial = next((port for port in outputs.values() if port is not None), None)
        time.sleep(self.settings.tx_inter_packet_delay)


    def refresh_serial_outputs(self) -> None:
        """Close removed outputs and retain open ports for unchanged device paths."""
        previous = self.serial_outputs or {}
        ports = {interface.serial_interface: port for interface, port in previous.items()}
        outputs: dict[SerialInterfaceSettings, O[serial.Serial]] = {}
        for interface in self.settings.serial_interfaces:
            if interface.enabled:
                outputs[interface] = ports.pop(interface.serial_interface, None)
        for device, port in ports.items():
            if port is not None:
                try:
                    port.close()
                except (SerialException, OSError, termios.error):
                    pass
            self.serial_failure_counts.pop(device, None)
            self.serial_failed_ports.discard(device)
            self.serial_send_successes.discard(device)
            self.serial_health_events.put(('Output', device, False))
        self.serial_outputs = outputs
        self.tx_serial      = self.rx_serial = next((port for port in outputs.values() if port is not None), None)


    def configure_serial_notifications(self, settings: 'Settings') -> None:
        """Share persisted Source/Receiver policy with already forked workers."""
        self.dead_interface_notification_delay_s.value = int(settings.dead_interface_notification_delay_s)
        self.dead_interface_packet_thld.value          = int(settings.dead_interface_packet_thld)


    def record_serial_attempt(self,
                              interfaces : 'Sequence[SerialInterfaceSettings]',
                              successful : set[str],
                              *,
                              direction  : str,
                              ) -> None:
        """Count one completed logical attempt per lane, after all its repeats.

        Any usable copy on a lane resets its consecutive failure count. Publish
        only threshold/recovery transitions; the GUI owns visible reminders.
        Send and receive counters belong to their separate worker processes.
        """
        if direction == 'Input' and self.local_test_input is None:
            self.settings.refresh_serial_interfaces()
            enabled = {interface.serial_interface for interface in self.settings.serial_interfaces if interface.enabled}

            interfaces = [interface for interface in interfaces if interface.serial_interface in enabled]
            for device in tuple(self.serial_failure_counts):
                if device not in enabled:
                    self.serial_failure_counts.pop(device)
                    self.serial_failed_ports.discard(device)
                    self.serial_health_events.put((direction, device, False))
        for interface in interfaces:
            if not interface.enabled:
                continue
            device = interface.serial_interface
            if device in successful:
                self.serial_failure_counts[device] = 0
                if device in self.serial_failed_ports:
                    self.serial_failed_ports.remove(device)
                    self.serial_health_events.put((direction, device, False))
                continue
            failures = self.serial_failure_counts.get(device, 0) + 1
            self.serial_failure_counts[device] = failures
            if failures >= self.dead_interface_packet_thld.value and device not in self.serial_failed_ports:
                self.serial_failed_ports.add(device)
                self.serial_health_events.put((direction, device, True))


    def finish_serial_send(self) -> None:
        """Record one complete outgoing logical packet, including its repeats."""
        if self.serial_outputs is not None:
            self.record_serial_attempt(list(self.serial_outputs), self.serial_send_successes, direction='Output')
            self.serial_send_successes.clear()


    def search_loop(self) -> str:
        """Loop that searches for USB-to-serial interface."""
        while True:
            device_names: list[str] = sorted(os.listdir('/dev/'))
            for f in device_names:
                if f.startswith('ttyUSB'):
                    self.init_found = True
                    return f'/dev/{f}'
            if not self._serial_connected_once:
                raise SerialInterfaceError(SerialInterfaceError.DISCONNECTED)
            self._report_serial_error(SerialInterfaceError.DISCONNECTED)
            time.sleep(0.1)

    def search_serial_interface(self) -> str:
        """Search for a serial interface."""
        if self.settings.session_usb_serial_adapter:
            interface = self.search_loop()
        else:
            while self.settings.built_in_serial_interface not in os.listdir('/dev/'):
                if not self._serial_connected_once:
                    raise SerialInterfaceError(SerialInterfaceError.DISCONNECTED)
                self._report_serial_error(SerialInterfaceError.DISCONNECTED)
                time.sleep(0.1)
            interface = f'/dev/{self.settings.built_in_serial_interface}'

        return interface

    def establish_serial(self, interface: O['SerialInterfaceSettings'] = None) -> None:
        """Create a new Serial object.

        By setting the Serial object's timeout to 0, the method
        `Serial().read_all()` will return 0..N bytes where N is the serial
        interface buffer size (496 bytes for FTDI FT232R for example).
        This is not enough for large packets. However, in this case,
        `read_all` will return
            a) immediately when the buffer is full
            b) if no bytes are received during the time it would take
               to transmit the next byte of the datagram.

        This type of behavior allows us to read 0..N bytes from the
        serial interface at a time, and add them to a bytearray buffer.

        In our implementation below, if the receiver side stops
        receiving data when it calls `read_all`, it starts a timer that
        is evaluated with every subsequent call of `read_all` that
        returns an empty string. If the timer exceeds the
        `settings.rx_receive_timeout` value (twice the time it takes to
        send the next byte with given baud rate), the gateway object
        will return the received packet.

        The timeout timer is triggered intentionally by the transmitter
        side Gateway object, that after each transmission sleeps for
        `settings.tx_inter_packet_delay` seconds. This value is set to
        twice the length of `settings.rx_receive_timeout`, or four times
        the time it takes to send one byte with given baud rate.

        Use the supplied interface's device path when provided. Retain that
        selection during reconnect attempts instead of searching for another
        adapter. Baud rate remains global and the nonblocking timeout stays zero.
        """
        # Opening can fail while the device still exists (e.g. missing permissions).
        # During startup, return to login. During recovery, retain the pending packet
        # and wait for the selected interface to become usable again.
        if self.tx_serial is not None:
            try:
                self.tx_serial.close()
            except (SerialException, OSError):
                pass
        self.tx_serial = self.rx_serial = None
        while True:
            try:
                device = self.search_serial_interface() if interface is None else interface.serial_interface

                serial_interface = serial.Serial(device,
                                                 self.settings.session_serial_baudrate,
                                                 timeout=0)
                # PyCharm includes both platform-specific Serial classes in the constructor type.
                # noinspection PyTypeChecker
                self.tx_serial = self.rx_serial = serial_interface
                self.settings.session_serial_interface = device
            except (SerialException, OSError):
                message = serial_open_failure_message()
                if not self._serial_connected_once:
                    raise SerialInterfaceError(message)
                if interface is None:
                    self._report_serial_error(message)
                time.sleep(0.1)
                continue
            self._serial_connected_once = True
            if self._reported_serial_error:
                self.serial_events.put(('', str(serial_interface.port)))
                self._reported_serial_error = ''
            return

    def _report_serial_error(self, message: str) -> None:
        """Report each change in failure reason once per transport worker."""
        if message != self._reported_serial_error:
            port = str(self.tx_serial.port) if self.tx_serial is not None else ''
            self.serial_events.put((message, port))
            self._reported_serial_error = message

    def drain_serial_events(self) -> list[tuple[str, str]]:
        """Read worker serial failures and recovery events without blocking Qt."""
        events: list[tuple[str, str]] = []
        while True:
            try:
                events.append(self.serial_events.get_nowait())
            except Empty:
                return events

    def read_serial(self) -> bytes:
        """Read packet from serial interface.

        Read 0..N bytes from serial interface, where N is the buffer
        size of the serial interface. Once `read_buffer` has data, and
        the interface hasn't returned data long enough for the timer to
        exceed the timeout value, return received data.
        """
        if self.rx_serial is None:
            raise CriticalError('Serial interface has not been initialized.')

        while True:
            try:
                start_time  = 0.0
                read_buffer = bytearray()
                while True:
                    read = self.rx_serial.read_all()
                    if read:
                        start_time = time.monotonic()
                        read_buffer.extend(read)
                    else:
                        if read_buffer:
                            delta = time.monotonic() - start_time
                            if delta > self.settings.rx_receive_timeout:
                                return bytes(read_buffer)
                        else:
                            time.sleep(0.0001)

            except (EOFError, KeyboardInterrupt):
                pass
            except (OSError, SerialException):
                self._report_serial_error(SerialInterfaceError.DISCONNECTED)
                self.establish_serial()


    def read_serial_copy(self, interface: 'SerialInterfaceSettings') -> SerialPacketCopy:
        """Read one timestamped copy, reconnecting the selected serial interface.

        Establish the supplied interface before the first call. Each reader
        process owns its gateway's serial port; retain it between packets.
        Keep the outer recovery behavior of read_serial, discarding partial
        failed frames before retrying on the same configured device.
        """
        if self.rx_serial is None:
            raise CriticalError('Serial interface has not been initialized.')

        while True:
            try:
                return read_serial_copy(self.rx_serial, interface,
                                        receive_timeout=self.settings.rx_receive_timeout)
            except (EOFError, KeyboardInterrupt):
                pass
            except (OSError, SerialException):
                self.establish_serial(interface)


    def read_serial_copies(self,
                           copies_queue : 'Queue[SerialPacketCopy]',
                           interface    : 'SerialInterfaceSettings',
                           ) -> None:
        """Read one configured interface continuously in its dedicated process.

        Return without opening disabled interfaces. Publish completed wire
        copies and their timestamps to the scheduler's queue, retaining the
        open port between packets. Keep read_serial_copy's reconnect behavior.
        The scheduler owns process lifetime; this worker closes its owned port
        when unwinding, without decoding, grouping, or suppressing copies.
        Reset inherited SIGTERM handling so the scheduler can terminate it.
        """
        if not interface.enabled:
            return

        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        try:
            # A missing configured lane must not terminate its healthy siblings.
            self._serial_connected_once = True
            self.establish_serial(interface)
            while True:
                copy = self.read_serial_copy(interface)
                copies_queue.put(copy)
        finally:
            if self.tx_serial is not None:
                try:
                    self.tx_serial.close()
                except (OSError, SerialException):
                    pass
            self.tx_serial = self.rx_serial = None


    def collect_serial_packets(self,
                               copies_queue          : 'Queue[SerialPacketCopy]',
                               packets_queue         : 'Queue[tuple[datetime, bytes | SerialPacketDelivery]]',
                               replay_count          : 'sharedctypes.Synchronized[int]',
                               *,
                               grouping_window_ns    : int,
                               delivery_history_size : int,
                               ) -> None:
        """Publish validated deliveries and raw frames from unrecoverable groups.

        Run in a dedicated process with copies from the configured readers.
        Retain pending copies and bounded delivery history across packets for
        breadth voting and duplicate suppression. Require explicit timing and
        history limits so the caller can tune them during hardware testing.
        Snapshot the shared Automatic replay count at each reconstruction attempt;
        setting changes apply to the next attempt, including the original copy.

        Output records carry decoded bytes and their receive-start anchor;
        dispatchers must bypass further transport decoding. The caller owns
        both queues and the process lifetime, monitors failures, and stops this
        worker before closing its queues. The worker raises queue and receive errors.
        Timestamp each outcome after collection/validation, preserving the
        dispatcher's existing wall-clock receipt time separately from monotonic
        reader metadata. Failed groups publish one observed wire frame as raw
        bytes for dispatcher corruption reporting; these still require validation.
        Reset inherited SIGTERM handling so the scheduler can terminate it.
        """
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        if grouping_window_ns <= 0:
            raise ValueError('The serial grouping window must be positive.')
        if delivery_history_size <= 0:
            raise ValueError('Serial delivery history must have a positive maximum length.')

        pending_copies : list[SerialPacketCopy]      = []
        deliveries     : deque[SerialPacketDelivery] = deque(maxlen=delivery_history_size)

        health = SerialReceiveHealth(self, replay_count, grouping_window_ns)

        while True:
            packet = receive_serial_packet(self,
                                           copies_queue,
                                           pending_copies,
                                           deliveries,
                                           health,
                                           grouping_window_ns = grouping_window_ns,
                                           replay_count       = replay_count)
            packets_queue.put((datetime.now(), packet))


    @staticmethod
    def stop_serial_readers(readers: 'Sequence[Process]') -> None:
        """Terminate, reap, and close reader processes owned by the caller.

        Signal all started readers before waiting for any of them. Kill a
        reader that does not stop after termination; close unstarted handles
        too, so partial launch failures leave no owned process resources.
        The caller retains ownership of the copies queue.
        """
        for reader in readers:
            if reader.pid is not None and reader.is_alive():
                reader.terminate()

        for reader in readers:
            if reader.pid is not None:
                reader.join(timeout=1.0)
                if reader.is_alive():
                    reader.kill()
                    reader.join(timeout=1.0)
            reader.close()


    def start_serial_readers(self, copies_queue: 'Queue[SerialPacketCopy]') -> list[Process]:
        """Start one process per enabled interface and return the owned handles.

        Call from the non-daemon scheduler using TFC's configured fork start
        method. Each child opens its own port and publishes to copies_queue.
        The caller must stop the returned readers before disposing of that
        queue. If a reader fails to start, stop any readers already created
        and raise the error. Discard the queue before retrying.
        """
        readers: list[Process] = []

        all_started = False
        try:
            interfaces = (self.local_test_input.interfaces[:] if self.local_test_input is not None
                          else self.settings.serial_interfaces)
            for interface in interfaces:
                if not interface.enabled:
                    continue
                reader = Process(name   = f'serial_reader:{interface.serial_interface}',
                                 target = self.read_local_copies if self.local_test_input is not None else self.read_serial_copies,
                                 args   = (copies_queue, interface))
                readers.append(reader)
                reader.start()
            all_started = True
        finally:
            if not all_started:
                if self.local_test_input is not None:
                    self.stop_local_readers(readers)
                else:
                    self.stop_serial_readers(readers)
        return readers


    @staticmethod
    def check_serial_readers(readers: 'Sequence[Process]') -> None:
        """Raise if an owned serial reader is no longer running.

        A successful Process.start does not confirm that its child opened
        the port. Include the process name and exit code so the scheduler's
        failure identifies the affected interface without guessing a cause.
        """
        for reader in readers:
            if not reader.is_alive():
                raise RuntimeError(f'Serial reader {reader.name} is not running (exit code: {reader.exitcode}).')


    def run_serial_receiver(self,
                            packets_queue         : 'Queue[tuple[datetime, bytes | SerialPacketDelivery]]',
                            should_stop           : 'Callable[[], bool]',
                            replay_count          : 'sharedctypes.Synchronized[int]',
                            *,
                            grouping_window_ns    : int,
                            delivery_history_size : int,
                            ) -> None:
        """Own the serial readers and collector until stopped or a worker exits.

        Run as the non-daemon scheduler using TFC's configured fork method.
        Own the wire-copy queue and every worker handle locally. Return without
        launching workers if shutdown is requested or no interfaces are enabled.
        Report any worker exit, including exit code zero, as a receive failure.
        The caller supplies a stop predicate; signal handlers can set a plain
        flag without acquiring locks or interrupting worker startup/cleanup.

        Stop readers before terminating the collector, then dispose of the
        internal queue. Shutdown discards pending copies. The caller owns the
        packet output queue, monitors this scheduler, and requests shutdown and
        joins it before closing that queue. Port readiness is separate from
        worker liveness. The caller starts the application and connects the
        packet output queue to the dispatcher.
        """
        if should_stop():
            return
        if grouping_window_ns <= 0:
            raise ValueError('The serial grouping window must be positive.')
        if delivery_history_size <= 0:
            raise ValueError('Serial delivery history must have a positive maximum length.')
        if self.local_test_input is None and not any(interface.enabled for interface in self.settings.serial_interfaces):
            return

        copies_queue: Queue[SerialPacketCopy] = Queue()

        try:
            collector = Process(name   = 'serial_collector',
                                target = self.collect_serial_packets,
                                args   = (copies_queue, packets_queue, replay_count),
                                kwargs = {'grouping_window_ns'    : grouping_window_ns,
                                          'delivery_history_size' : delivery_history_size})
            readers: list[Process] = []
            try:
                collector.start()
                readers = self.start_serial_readers(copies_queue)

                while not should_stop():
                    if self.local_test_input is not None:
                        self.refresh_serial_readers(copies_queue, readers)
                    elif self.settings.refresh_serial_interfaces():
                        self.refresh_serial_readers(copies_queue, readers)
                    self.check_serial_readers(readers)
                    if not collector.is_alive():
                        raise RuntimeError(f'Serial collector {collector.name} is not running '
                                           f'(exit code: {collector.exitcode}).')
                    time.sleep(0.1)
            finally:
                try:
                    if self.local_test_input is not None:
                        self.stop_local_readers(readers)
                    else:
                        self.stop_serial_readers(readers)
                finally:
                    if collector.pid is not None:
                        if collector.is_alive():
                            collector.terminate()
                        collector.join(timeout=1.0)
                        if collector.is_alive():
                            collector.kill()
                            collector.join(timeout=1.0)
                    collector.close()
        finally:
            copies_queue.close()
            copies_queue.join_thread()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                   Qubes                                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def send_over_qrexec(self, packet: bytes) -> None:
        """Send packet content over the Qubes' qrexec RPC.

        More information at https://www.qubes-os.org/doc/qrexec/

        The packet is encoded with ASCII85 to ensure e.g. 0x0a
        byte is not interpreted as line feed by the RPC service.
        """
        target_vm   = QubesLiterals.QUBES_NET_VM_NAME    if self.settings.program_id == ProgramID.TX else QubesLiterals.QUBES_DST_VM_NAME
        dom0_policy = QubesLiterals.QUBES_SRC_NET_POLICY if self.settings.program_id == ProgramID.TX else QubesLiterals.QUBES_NET_DST_POLICY

        subprocess.Popen(['/usr/bin/qrexec-client-vm', target_vm, dom0_policy],
                         stdin  = subprocess.PIPE,
                         stdout = subprocess.DEVNULL,
                         stderr = subprocess.DEVNULL
                         ).communicate(base64.b85encode(packet))

    def read_qubes_buffer_file(self) -> bytes:
        """Read packet from oldest buffer file."""
        incoming_packet = QubesLiterals.QUBES_BUFFER_INCOMING_PACKET
        incoming_dir    = QubesLiterals.QUBES_BUFFER_INCOMING_DIR

        max_bytes = (QubesLimits.RELAY_BUFFER_BYTES if self.settings.program_id == ProgramID.RP
                     else QubesLimits.BUFFER_FILE_BYTES)

        ensure_dir(incoming_dir)

        while not any([f for f in os.listdir(incoming_dir) if f.startswith(incoming_packet)]):
            time.sleep(0.001)

        packet, _ = read_oldest_buffer_file(incoming_dir, incoming_packet, max_bytes)

        try:
            packet = base64.b85decode(packet)
        except ValueError:
            raise SoftError('Warning: Received packet had invalid Base85 encoding.')

        return packet


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Local Testing                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def close_local_outputs(self) -> None:
        """Release socket writers inherited by a receive process."""
        for connection in self.local_outputs.values():
            connection.close()
        self.local_outputs.clear()

    def write_local_copy(self,
                         device : str,
                         packet : bytes,
                         start  : Barrier,
                         ) -> None:
        """Send one framed copy over a packet-scoped simulator connection.

        Release the connection after each write so the GUI and forked sender
        can both reach a diode without an idle writer holding its reader.
        """
        assert self.local_test_output is not None
        link = self.local_test_output
        start.wait()
        while any(interface.serial_interface == device and interface.enabled for interface in link.interfaces[:]):
            try:
                if device not in self.local_outputs:
                    connection = multiprocessing.connection.Client(link.address(device, 'input'))
                    self.local_outputs[device] = cast(LocalTestConnection, connection)
                self.local_outputs[device].send(packet)
                self.local_outputs.pop(device).close()
                return
            except (EOFError, OSError):
                previous = self.local_outputs.pop(device, None)
                if previous is not None:
                    previous.close()
                time.sleep(0.1)

    def send_local_copies(self, packet: bytes) -> None:
        """Broadcast one already-framed logical packet through enabled sockets."""
        assert self.local_test_output is not None
        devices = [interface.serial_interface for interface in self.local_test_output.interfaces[:] if interface.enabled]
        for device in tuple(self.local_outputs):
            if device not in devices:
                self.local_outputs.pop(device).close()
        if devices:
            start = Barrier(len(devices))
            with ThreadPoolExecutor(max_workers=len(devices)) as workers:
                submitted = False
                try:
                    pending = []
                    for device in devices:
                        pending.append(workers.submit(self.write_local_copy, device, packet, start))
                    submitted = True
                finally:
                    if not submitted:
                        start.abort()
                for future in pending:
                    future.result()
        time.sleep(Delay.LOCAL_TESTING_PACKET_DELAY)

    def read_local_copies(self,
                          copies_queue : 'Queue[SerialPacketCopy]',
                          interface    : 'SerialInterfaceSettings',
                          ) -> None:
        """Read one mock diode in a child process and timestamp observed bytes."""
        assert self.local_test_input is not None
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        address = self.local_test_input.address(interface.serial_interface, 'output')
        with multiprocessing.connection.Listener(address) as listener:
            while True:
                connection = listener.accept()
                try:
                    while True:
                        if not connection.poll(0.1):
                            continue
                        started = time.monotonic_ns()
                        packet  = connection.recv()

                        completed = time.monotonic_ns()
                        if not isinstance(packet, bytes):
                            raise ValueError('A local diode must send packet bytes.')
                        copies_queue.put(SerialPacketCopy(interface, packet, started, completed))
                except (EOFError, OSError):
                    pass
                finally:
                    connection.close()

    def stop_local_readers(self, readers: 'Sequence[Process]') -> None:
        """Reap socket readers before removing their owned listener addresses."""
        assert self.local_test_input is not None
        devices = [reader.name.removeprefix('serial_reader:') for reader in readers]

        self.stop_serial_readers(readers)
        for device in devices:
            address = self.local_test_input.address(device, 'output')
            try:
                os.unlink(address)
            except FileNotFoundError:
                pass

    def refresh_serial_readers(self,
                              copies_queue : 'Queue[SerialPacketCopy]',
                              readers      : list[Process],
                              ) -> None:
        """Start or stop changed interfaces while retaining healthy readers."""
        interfaces = (self.local_test_input.interfaces[:] if self.local_test_input is not None
                      else self.settings.serial_interfaces)
        enabled = [interface for interface in interfaces if interface.enabled]
        desired = {f'serial_reader:{interface.serial_interface}' for interface in enabled}
        for reader in tuple(readers):
            if reader.name not in desired:
                if self.local_test_input is not None:
                    self.stop_local_readers([reader])
                else:
                    self.stop_serial_readers([reader])
                readers.remove(reader)
        running = {reader.name for reader in readers}
        for interface in enabled:
            name = f'serial_reader:{interface.serial_interface}'
            if name not in running:
                reader = Process(name   = name,
                                 target = self.read_local_copies if self.local_test_input is not None
                                          else self.read_serial_copies,
                                 args   = (copies_queue, interface))
                readers.append(reader)
                reader.start()


    def server_establish_socket(self) -> None:
        """Initialize the receiver (IPC server).

        The multiprocessing connection during local test does not
        utilize authentication keys* because a MITM-attack against the
        connection requires endpoint compromise, and in such situation,
        MITM attack is not nearly as effective as key/screen logging or
        RAM dump.

            * https://docs.python.org/3/library/multiprocessing.html#authentication-keys

        Similar to the case of standard mode of operation, all sensitive
        data that passes through the socket/serial interface and Relay
        Program is encrypted. A MITM attack between the sockets could of
        course be used to e.g. inject public keys, but like with all key
        exchanges, that would only work if the user neglects fingerprint
        verification.

        Another reason why the authentication key is useless, is the key
        needs to be pre-shared. This means there's two ways to share it:

            1) Hard-code the key to source file from where malware could
               read it.

            2) Force the user to manually copy the PSK from one program
               to another. This would change the workflow that the local
               test configuration tries to simulate.

        To conclude, the local test configuration should never be used
        under a threat model where endpoint security is of importance.
        """
        listener: O[multiprocessing.connection.Listener] = None
        try:
            socket_number = (self._profile_socket_number(SocketNumber.RP_LISTEN)
                             if self.settings.program_id == ProgramID.RP
                             else self._profile_socket_number(SocketNumber.DST_LISTEN))
            listener = multiprocessing.connection.Listener((NetworkLiterals.LOCALHOST, socket_number))
            assert listener is not None
            self.rx_socket = listener.accept()
        except KeyboardInterrupt:
            graceful_exit()
        finally:
            if listener is not None:
                listener.close()

    def client_establish_socket(self) -> None:
        """Initialize the transmitter (IPC client)."""
        try:
            while True:
                try:
                    if self.settings.program_id == ProgramID.TX:
                        socket_number = (
                            self._profile_socket_number(SocketNumber.SRC_DD_LISTEN)
                            if self.settings.data_diode_sockets
                            else self._profile_socket_number(SocketNumber.RP_LISTEN)
                        )
                    else:
                        socket_number = (
                            self._profile_socket_number(SocketNumber.DST_DD_LISTEN)
                            if self.settings.data_diode_sockets
                            else self._profile_socket_number(SocketNumber.DST_LISTEN)
                        )

                    try:
                        self.tx_socket = multiprocessing.connection.Client((NetworkLiterals.LOCALHOST, socket_number))
                    except ConnectionRefusedError:
                        time.sleep(0.1)
                        continue

                    break

                except socket.error:
                    time.sleep(0.1)

        except KeyboardInterrupt:
            graceful_exit()

    def _profile_socket_number(self, base_socket: SocketNumber) -> int:
        """Return the local-testing socket number for this profile."""
        return int(base_socket) + ((int(self.settings.local_test_profile) - 1) * 10)

    def read_socket(self) -> bytes:
        """Read packet from socket interface."""
        while True:
            if self.rx_socket is None:
                raise CriticalError('Socket interface has not been initialized.')

            rx_socket = self.rx_socket

            try:
                packet = rx_socket.recv()  # type: bytes
                return packet
            except KeyboardInterrupt:
                pass
            except EOFError:
                self.rx_socket = None
                self.server_establish_socket()
            except OSError:
                self.rx_socket = None
                self.server_establish_socket()


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Error Correction/Detection                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def add_error_correction(self, packet: bytes) -> bytes:
        """Add error correction to packet that will be output.

        Reed-Solomon codes detect and correct errors during serial transmission.
        Qubes uses its separate checksum framing instead of serial error correction.
        """
        if not self.settings.qubes:
            return bytes(self.rs.encode(packet))
        else:
            packet += hashlib.blake2b(packet, digest_size=FieldLength.PACKET_CHECKSUM).digest()
        return packet

    def detect_errors(self, packet: bytes, *, output: bool = True) -> bytes:
        """Handle received packet error detection and/or correction."""
        if self.settings.qubes:
            try:
                packet = base64.b85decode(packet)
            except ValueError:
                raise SoftError('Error: Received packet had invalid Base85 encoding.', output=output)

        if not self.settings.qubes:
            try:
                if len(packet) <= 2 * self.settings.session_serial_error_correction:
                    raise ReedSolomonError('The received RS packet is too short to contain data.')
                decoded_packet, _ = self.rs.decode(packet)
                return bytes(decoded_packet)
            except ReedSolomonError:
                raise SoftError('Error: Reed-Solomon failed to correct errors in the received packet.', bold=True, output=output)
        else:
            packet, checksum = separate_trailer(packet, FieldLength.PACKET_CHECKSUM)

            if hashlib.blake2b(packet, digest_size=FieldLength.PACKET_CHECKSUM).digest() != checksum:
                raise SoftError('Warning! Received packet had an invalid checksum.', bold=True, output=output)
            return packet
