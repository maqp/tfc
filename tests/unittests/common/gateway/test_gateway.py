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
import hashlib
import multiprocessing
import multiprocessing.connection
import os
import socket
import subprocess
import termios
import unittest

from dataclasses import replace
from datetime import datetime
from multiprocessing.queues import Queue as ProcessQueue
from queue import Queue
from types import SimpleNamespace
from typing import Any, Callable, cast, Optional as O
from unittest.mock import call, MagicMock, Mock, patch

import serial

from serial.serialutil import SerialException

from src.common.crypto.pt_ct import LocalKeySetCT
from src.common.exceptions import SerialInterfaceError, SoftError
from src.common.gateway.gateway import Gateway, LocalTestConnection, is_local_key_packet, is_relay_buffer_key_packet, serial_open_failure_message
from src.common.launch_args import LaunchArgumentsTCB
from src.common.gateway.reed_solomon import ReedSolomonError, RSCodec
from src.common.gateway.serial_interface import SerialInterfaceSettings
from src.common.gateway.serial_receive import SerialPacketCopy
from src.common.statics import CompoundFieldLength, DatagramHeader, FieldLength, NetworkLiterals, ProgramID, ProgramName, QubesLimits, QubesLiterals, SocketNumber
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolTestRun
from src.common.utils.encoding import int_to_bytes
from src.database.db_settings import Settings
from src.database.db_settings_gateway import GatewaySettings
from src.datagrams.tx_rp.buffer_key import DatagramRelayBufferKey
from src.datagrams.tx_rp.command.change_setting import DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.command_security import DatagramRelayCommandClearPacketHistory
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.message import DatagramOutgoingMessage
from tests.utils import TFCTestCase


class DatagramForTest:
    """Minimal accepted datagram used to test Gateway public boundaries."""

    @staticmethod
    def to_txp_rep_bytes() -> bytes:
        """Return deterministic Transmitter-to-Relay bytes."""
        return b'txp'

    @staticmethod
    def to_rep_rxp_bytes() -> bytes:
        """Return deterministic Relay-to-Receiver bytes."""
        return b'rxp'


def gateway(*,
            program_id           : ProgramID = ProgramID.TX,
            local_testing_mode   : bool      = False,
            qubes                : bool      = False,
            error_correction     : int       = 5,
            data_diode_sockets   : bool      = False,
            local_test_profile   : int       = 1,
            ) -> Gateway:
    """Create a Gateway without opening an external transport."""
    instance = Gateway.__new__(Gateway)
    instance.settings = SimpleNamespace(program_id                      = program_id,
                                        local_testing_mode              = local_testing_mode,
                                        qubes                           = qubes,
                                        session_serial_error_correction = error_correction,
                                        tx_inter_packet_delay           = 0.01,
                                        rx_receive_timeout              = 0.01,
                                        session_usb_serial_adapter      = True,
                                        built_in_serial_interface       = 'ttyS0',
                                        session_serial_baudrate         = 115200,
                                        data_diode_sockets              = data_diode_sockets,
                                        local_test_profile              = local_test_profile,
                                        serial_interfaces               = [],
                                        refresh_serial_interfaces       = Mock(return_value=False))
    instance.buffer_key = None
    instance.tx_serial  = None
    instance.rx_serial  = None
    instance.tx_socket  = None
    instance.rx_socket  = None

    instance.serial_outputs = None

    instance.serial_failure_counts = {}
    instance.serial_failed_ports   = set()
    instance.serial_send_successes = set()

    instance.dead_interface_notification_delay_s = Mock(value=600)
    instance.dead_interface_packet_thld          = Mock(value=2)

    instance.serial_health_events = cast('ProcessQueue[tuple[str, str, bool]]', cast(object, Queue()))

    instance.local_test_input  = None
    instance.local_test_output = None

    instance.local_outputs = {}

    instance.rs         = MagicMock(wraps=RSCodec(2 * error_correction))
    instance.test_run   = False
    instance.init_found = False
    instance._serial_connected_once = False
    instance._reported_serial_error = ''
    instance.serial_events = MagicMock()
    return instance


def launch_arguments(*, test_run: bool = False) -> LaunchArgumentsTCB:
    """Create ordinary Transmitter launch arguments for Gateway construction."""
    return LaunchArgumentsTCB(ProgramName.TRANSMITTER,
                              ProgramID.TX,
                              BoolLocalTest(False),
                              BoolDataDiodeSockets(False),
                              BoolQubes(False),
                              BoolTestRun(test_run))


def private_method(instance: Gateway, name: str) -> Any:
    """Return a private Gateway helper needed for focused transport tests."""
    return getattr(instance, name)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Initialization                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestSerialOpenFailureMessage(unittest.TestCase):
    """Distinguish an inactive login group from unavailable serial hardware."""

    def test_effective_primary_or_supplementary_dialout_membership_prevents_restart_hint(self) -> None:
        for supplementary, primary in (([20, 275], 1000), ([], 275), ([20], 1000)):
            with self.subTest(supplementary=supplementary, primary=primary):
                with (patch('src.common.gateway.gateway.grp.getgrnam', return_value=SimpleNamespace(gr_gid=275)),
                      patch.object(os, 'getgroups', return_value=supplementary),
                      patch.object(os, 'getegid', return_value=primary)):
                    expected = (SerialInterfaceError.DISCONNECTED if 275 in supplementary or primary == 275
                                else SerialInterfaceError.OPEN_FAILED)
                    self.assertEqual(serial_open_failure_message(), expected)

    def test_address_membership_that_is_not_active_in_the_process_still_needs_restart(self) -> None:
        """A newly updated group database cannot grant access to an old login session."""
        group = SimpleNamespace(gr_gid=275, gr_mem=['current-user'])
        with (patch('src.common.gateway.gateway.grp.getgrnam', return_value=group),
              patch.object(os, 'getgroups', return_value=[20]),
              patch.object(os, 'getegid', return_value=1000)):
            self.assertEqual(serial_open_failure_message(), SerialInterfaceError.OPEN_FAILED)

    def test_uucp_is_used_only_when_dialout_does_not_exist(self) -> None:
        for active, expected in (([275], SerialInterfaceError.DISCONNECTED),
                                  ([], SerialInterfaceError.OPEN_FAILED)):
            with self.subTest(active=active):
                with (patch('src.common.gateway.gateway.grp.getgrnam',
                            side_effect=[KeyError('dialout'), SimpleNamespace(gr_gid=275)]) as groups,
                      patch.object(os, 'getgroups', return_value=active),
                      patch.object(os, 'getegid', return_value=1000)):
                    self.assertEqual(serial_open_failure_message(), expected)
                    self.assertEqual(groups.call_args_list, [call('dialout'), call('uucp')])

    def test_missing_serial_groups_do_not_produce_a_restart_hint(self) -> None:
        with patch('src.common.gateway.gateway.grp.getgrnam', side_effect=KeyError):
            self.assertEqual(serial_open_failure_message(), SerialInterfaceError.DISCONNECTED)


class TestGatewayInitialization(unittest.TestCase):
    """Test selection of the Gateway transport at construction."""

    def test_local_program_roles_open_their_required_socket_endpoints(self) -> None:
        """Connect source, destination, and Relay roles to the correct endpoints."""
        cases = ((ProgramID.TX, 1, 0),
                 (ProgramID.RP, 1, 1),
                 (ProgramID.RX, 0, 1))

        for program_id, client_calls, server_calls in cases:
            with self.subTest(program_id=program_id):
                settings = SimpleNamespace(local_testing_mode              = True,
                                           program_id                      = program_id,
                                           session_serial_error_correction = 3,
                                           qubes                           = False)
                arguments = launch_arguments()

                with patch('src.common.gateway.gateway.GatewaySettings', return_value=settings), \
                        patch('src.common.gateway.gateway.RSCodec') as mock_rs, \
                        patch.object(Gateway, 'client_establish_socket') as client, \
                        patch.object(Gateway, 'server_establish_socket') as server:
                    instance = Gateway(arguments)

                self.assertIs(instance.settings, settings)
                self.assertFalse(instance.init_found)
                mock_rs.assert_called_once_with(6)
                self.assertEqual(client.call_count, client_calls)
                self.assertEqual(server.call_count, server_calls)

    def test_standard_serial_mode_and_non_serial_modes_choose_expected_setup(self) -> None:
        """Open serial only when neither Qubes nor test-run mode owns transport."""
        def open_default(opened_gateway: Gateway) -> None:
            """Expose the adapter selected by the existing serial discovery path."""
            opened_gateway.tx_serial = Mock(port='/dev/ttyUSB0')

        for role in (ProgramID.TX, ProgramID.RP, ProgramID.RX):
            for qubes, test_run, expected_calls in ((False, False, 1), (True, False, 0), (False, True, 0)):
                with self.subTest(role=role, qubes=qubes, test_run=test_run):
                    settings = SimpleNamespace(local_testing_mode              = False,
                                               program_id                      = role,
                                               serial_interfaces               = [],
                                               session_serial_error_correction = 5,
                                               qubes                           = qubes)
                    arguments = launch_arguments(test_run=test_run)
                    with (patch('src.common.gateway.gateway.GatewaySettings', return_value=settings),
                          patch('src.common.gateway.gateway.RSCodec'),
                          patch.object(Gateway, 'establish_serial', autospec=True, side_effect=open_default) as establish):
                        instance = Gateway(arguments)
                    self.assertEqual(establish.call_count, expected_calls)
                    if expected_calls:
                        interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
                        self.assertEqual(settings.serial_interfaces, [interface])
                        if role in (ProgramID.TX, ProgramID.RP):
                            self.assertEqual(instance.serial_outputs, {interface: instance.tx_serial})
                        else:
                            self.assertIsNone(instance.serial_outputs)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Datagram Output                              │
# └───────────────────────────────────────────────────────────────────────────┘

class TestGatewayDatagramOutput(TFCTestCase):
    """Test public datagram output APIs and numbered packet storage."""

    def test_local_key_header_detection_handles_qubes_and_numbered_packets(self) -> None:
        """Recognize bootstrap headers without treating encoded or numbered noise as keys."""
        packet = bytes(DatagramHeader.LOCAL_KEY) + b'ciphertext'

        self.assertTrue(is_local_key_packet(packet))
        self.assertTrue(is_local_key_packet(base64.b85encode(packet), qubes=True))
        self.assertFalse(is_local_key_packet(b'\xff', qubes=True))
        self.assertFalse(is_local_key_packet(bytes(FieldLength.ENCODED_INTEGER) + packet))
        self.assertFalse(is_local_key_packet(b''))

    def test_local_key_transport_is_identical_without_counters_or_cache(self) -> None:
        """Send identical serial bytes on both links without allocating packet IDs."""
        for correction in (1, 2):
            with self.subTest(error_correction=correction):
                source = gateway(error_correction=correction)
                relay  = gateway(program_id=ProgramID.RP, error_correction=correction)
                source_serial = Mock()
                relay_serial  = Mock()

                source.tx_serial = source_serial
                relay.tx_serial  = relay_serial
                source.rs = RSCodec(2 * correction)
                relay.rs  = RSCodec(2 * correction)

                ciphertext = LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT)
                datagram   = DatagramReceiverLocalKey(ciphertext)

                with (patch('src.common.gateway.gateway.allocate_packet_number') as allocate,
                      patch('src.common.gateway.gateway.cache_outgoing_packet') as cache,
                      patch('src.common.gateway.gateway.time.sleep')):
                    source.write_local_key(datagram)
                    source_packet = source_serial.write.call_args.args[0]
                    payload       = relay.detect_errors(source_packet)

                    self.assertEqual(payload, bytes(DatagramHeader.LOCAL_KEY) + ciphertext.ct_bytes)
                    forwarded = DatagramReceiverLocalKey.from_txp_rep_bytes(datetime(2026, 10, 19), payload[1:])
                    relay.write_local_key(forwarded)

                self.assertEqual(relay_serial.write.call_args.args[0], source_packet)
                allocate.assert_not_called()
                cache.assert_not_called()

    def test_tcb_datagram_writers_validate_type_and_preserve_cache_request(self) -> None:
        """Serialize accepted command, message, and Relay datagrams through one writer."""
        instance = gateway()
        setattr(instance, '_Gateway__write', Mock(return_value=11))

        with patch('src.common.gateway.gateway.DatagramReceiverCommand', DatagramForTest), \
                patch('src.common.gateway.gateway.DatagramOutgoingMessage', DatagramForTest), \
                patch('src.common.gateway.gateway.DatagramFileMulticast', DatagramForTest):
            self.assertEqual(instance.write_command(cast(DatagramReceiverCommand, cast(object, DatagramForTest())),
                                                    cache_packet=True), 11)
            self.assertEqual(instance.write_message(cast(DatagramOutgoingMessage, cast(object, DatagramForTest()))), 11)
            self.assertEqual(instance.write(cast(DatagramFileMulticast, cast(object, DatagramForTest()))), 11)

        self.assertEqual(private_method(instance, '_Gateway__write').call_args_list,
                         [call(b'txp', cache_packet=True), call(b'txp', cache_packet=False), call(b'txp', cache_packet=False)])

    def test_invalid_tcb_datagrams_escalate_through_critical_error(self) -> None:
        """Reject objects outside each Transmitter-facing datagram boundary."""
        instance = gateway()

        with patch('src.common.gateway.gateway.CriticalError', side_effect=RuntimeError) as critical:
            for method in (instance.write_command, instance.write_message, instance.write, instance.write_local_key):
                with self.subTest(method=method.__name__):
                    with self.assertRaises(RuntimeError):
                        cast(Callable[[object], int], cast(object, method))(object())
        self.assertEqual(critical.call_count, 4)

    def test_relay_writer_accepts_receiver_datagrams_and_rejects_other_values(self) -> None:
        """Use SoftError for the Relay-to-Receiver validation boundary."""
        instance = gateway(program_id=ProgramID.RP)
        setattr(instance, '_Gateway__send_packet', Mock())

        with (patch('src.common.gateway.gateway.DatagramReceiverCommand', DatagramForTest),
              patch('src.common.gateway.gateway.allocate_packet_number', return_value=12),
              patch('src.common.gateway.gateway.cache_outgoing_packet') as cache):
            packet = instance.write_rxp_datagram(cast(DatagramReceiverCommand, cast(object, DatagramForTest())))
        self.assertEqual(packet, int_to_bytes(12) + b'rxp')
        private_method(instance, '_Gateway__send_packet').assert_called_once_with(packet)
        cache.assert_not_called()

        self.assert_se("Invalid datagram type <class 'object'>",
                       instance.write_rxp_datagram,
                       object())

    def test_general_writer_accepts_packet_history_and_runtime_setting_datagrams(self) -> None:
        """Keep packet-history commands and replay settings in the explicit Gateway whitelist."""
        instance = gateway()
        setattr(instance, '_Gateway__write', Mock(side_effect=[42, 43]))
        clear_history    = DatagramRelayCommandClearPacketHistory()
        runtime_settings = DatagramRelayRuntimeSettings(True, False, 1)

        self.assertEqual(instance.write(clear_history, cache_packet=True), 42)
        self.assertEqual(instance.write(runtime_settings), 43)
        self.assertEqual(private_method(instance, '_Gateway__write').call_args_list,
                         [call(clear_history.to_txp_rep_bytes(), cache_packet=True),
                          call(runtime_settings.to_txp_rep_bytes(), cache_packet=False)])

    def test_numbered_output_caches_only_when_requested_and_resends_unchanged_packets(self) -> None:
        """Keep packet counters stable across cached replay output."""
        instance = gateway()
        setattr(instance, '_Gateway__send_packet', Mock())

        with patch('src.common.gateway.gateway.allocate_packet_number', side_effect=[7, 8]) as allocate, \
                patch('src.common.gateway.gateway.make_numbered_packet', side_effect=[b'numbered-7', b'numbered-8']) as make, \
                patch('src.common.gateway.gateway.cache_outgoing_packet') as cache:
            self.assertEqual(private_method(instance, '_Gateway__write')(b'first'), 7)
            self.assertEqual(private_method(instance, '_Gateway__write')(b'second', cache_packet=True), 8)

        self.assertEqual(allocate.call_args_list, [call(ProgramID.TX, None), call(ProgramID.TX, None)])
        self.assertEqual(make.call_args_list, [call(7, b'first'), call(8, b'second')])
        cache.assert_called_once_with(ProgramID.TX, 8, b'numbered-8', None)
        self.assertEqual(private_method(instance, '_Gateway__send_packet').call_args_list,
                         [call(b'numbered-7'), call(b'numbered-8')])

        with patch('src.common.gateway.gateway.load_cached_outgoing_packet', return_value=b'numbered-3') as load:
            instance.resend_cached_packet(3)
        load.assert_called_once_with(ProgramID.TX, 3, None)
        private_method(instance, '_Gateway__send_packet').assert_called_with(b'numbered-3')

        with patch.object(instance, 'finish_serial_send') as finish:
            instance.send_numbered_packet(b'already-numbered', finish=False)
            finish.assert_not_called()
            instance.send_numbered_packet(b'already-numbered')
            finish.assert_called_once_with()
        private_method(instance, '_Gateway__send_packet').assert_called_with(b'already-numbered')

    @patch('src.common.gateway.gateway.time.sleep')
    def test_numbered_output_uses_socket_qubes_or_serial_and_recovers_transport_failures(self, mock_sleep: Mock) -> None:
        """Frame once, then use each configured transport with reconnect handling."""
        socket_gateway = gateway(local_testing_mode=True)
        socket_gateway.add_error_correction = Mock(return_value=b'framed')
        socket_transport = MagicMock()
        socket_gateway.tx_socket = socket_transport
        private_method(socket_gateway, '_Gateway__send_packet')(b'packet')
        socket_transport.send.assert_called_once_with(b'framed')

        recovered_socket = MagicMock()
        socket_gateway.tx_socket = MagicMock(send=Mock(side_effect=BrokenPipeError))
        socket_gateway.client_establish_socket = Mock(side_effect=lambda: setattr(socket_gateway, 'tx_socket', recovered_socket))
        private_method(socket_gateway, '_Gateway__send_packet')(b'packet')
        socket_gateway.client_establish_socket.assert_called_once_with()
        recovered_socket.send.assert_called_once_with(b'framed')

        qubes_gateway = gateway(qubes=True)
        qubes_gateway.add_error_correction = Mock(return_value=b'framed')
        qubes_gateway.send_over_qrexec = Mock()
        private_method(qubes_gateway, '_Gateway__send_packet')(b'packet')
        qubes_gateway.send_over_qrexec.assert_called_once_with(b'framed')

        serial_gateway = gateway()
        serial_gateway.add_error_correction = Mock(return_value=b'framed')
        serial_transport = MagicMock()
        serial_gateway.tx_serial = serial_transport
        private_method(serial_gateway, '_Gateway__send_packet')(b'packet')
        serial_transport.write.assert_called_once_with(b'framed')
        serial_transport.flush.assert_called_once_with()

        recovered_serial = MagicMock()
        serial_gateway.tx_serial = MagicMock(write=Mock(side_effect=SerialException))
        serial_gateway.establish_serial = Mock(side_effect=lambda: setattr(serial_gateway, 'tx_serial', recovered_serial))
        private_method(serial_gateway, '_Gateway__send_packet')(b'packet')
        serial_gateway.establish_serial.assert_called_once_with()
        recovered_serial.write.assert_called_once_with(b'framed')

        test_gateway = gateway()
        test_gateway.test_run = BoolTestRun(True)
        with patch.object(test_gateway, 'add_error_correction', return_value=b'framed') as add_error_correction:
            self.assertIsNone(private_method(test_gateway, '_Gateway__send_packet')(b'packet'))
        add_error_correction.assert_called_once_with(b'packet')
        self.assertGreaterEqual(mock_sleep.call_count, 4)

    def test_read_dispatches_to_the_selected_transport(self) -> None:
        """Choose socket, Qubes file, or serial input from configured settings."""
        for local_testing_mode, qubes, method_name in ((True,  False, 'read_socket'),
                                                       (False, True,  'read_qubes_buffer_file'),
                                                       (False, False, 'read_serial')):
            with self.subTest(local_testing_mode=local_testing_mode, qubes=qubes):
                instance = gateway(local_testing_mode=local_testing_mode, qubes=qubes)
                setattr(instance, method_name, Mock(return_value=b'packet'))
                self.assertEqual(instance.read(), b'packet')
                getattr(instance, method_name).assert_called_once_with()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Serial and Qubes I/O                           │
# └───────────────────────────────────────────────────────────────────────────┘

class TestGatewaySerialAndQubesIO(unittest.TestCase):
    """Test serial framing, Qubes transport, and error detection."""

    def test_serial_interface_search_and_open_handle_expected_paths_and_errors(self) -> None:
        """Find USB interfaces, use configured built-in devices, and report absence."""
        instance = gateway()
        instance._serial_connected_once = True
        with patch.object(os, 'listdir', side_effect=[[], ['ttyS0', 'ttyUSB1']]), \
             patch('src.common.gateway.gateway.time.sleep'):
            self.assertEqual(instance.search_loop(), '/dev/ttyUSB1')
        self.assertTrue(instance.init_found)

        instance.search_loop = Mock(return_value='/dev/ttyUSB9')
        self.assertEqual(instance.search_serial_interface(), '/dev/ttyUSB9')

        instance.settings.session_usb_serial_adapter = False
        with patch.object(os, 'listdir', return_value=['ttyS0']):
            self.assertEqual(instance.search_serial_interface(), '/dev/ttyS0')
        instance._serial_connected_once = False
        with patch.object(os, 'listdir', return_value=[]), \
                patch('src.common.gateway.gateway.SerialInterfaceError', side_effect=lambda message: RuntimeError(message)) as fatal:
            fatal.DISCONNECTED = SerialInterfaceError.DISCONNECTED
            with self.assertRaisesRegex(RuntimeError, 'not connected'):
                instance.search_serial_interface()

        instance.search_serial_interface = Mock(return_value='/dev/ttyUSB0')
        with patch('src.common.gateway.gateway.serial.Serial', return_value=MagicMock()) as serial_constructor:
            instance.establish_serial()
        serial_constructor.assert_called_once_with('/dev/ttyUSB0', 115200, timeout=0)
        self.assertIs(instance.tx_serial, instance.rx_serial)

        instance._serial_connected_once = False
        with patch('src.common.gateway.gateway.serial.Serial', side_effect=SerialException), \
                patch('src.common.gateway.gateway.serial_open_failure_message', return_value=SerialInterfaceError.OPEN_FAILED), \
                patch('src.common.gateway.gateway.SerialInterfaceError', side_effect=lambda message: RuntimeError(message)) as fatal:
            fatal.OPEN_FAILED = SerialInterfaceError.OPEN_FAILED
            with self.assertRaisesRegex(RuntimeError, 'System restart may be required'):
                instance.establish_serial()

    @patch('src.common.gateway.gateway.time.sleep')
    @patch('src.common.gateway.gateway.time.monotonic', side_effect=[1.0, 2.0])
    def test_serial_read_collects_bytes_after_idle_timeout_and_recovers_from_errors(self, _monotonic: Mock, _sleep: Mock) -> None:
        """Return accumulated bytes after a timeout and reopen serial after transport errors."""
        instance = gateway()
        instance.rx_serial = MagicMock(read_all=Mock(side_effect=[b'A', b'', b'']))
        _monotonic.side_effect = [1.0, 1.005, 2.0]
        self.assertEqual(instance.read_serial(), b'A')

        instance.rx_serial = MagicMock(read_all=Mock(side_effect=SerialException))
        replacement = MagicMock(read_all=Mock(side_effect=[b'B', b'']))
        instance.establish_serial = Mock(side_effect=lambda: setattr(instance, 'rx_serial', replacement))
        with patch('src.common.gateway.gateway.time.monotonic', side_effect=[3.0, 4.0]):
            self.assertEqual(instance.read_serial(), b'B')
        instance.establish_serial.assert_called_once_with()

        instance.rx_serial = MagicMock(read_all=Mock(side_effect=[KeyboardInterrupt, b'', b'C', b'']))
        with patch('src.common.gateway.gateway.time.monotonic', side_effect=[5.0, 6.0]):
            self.assertEqual(instance.read_serial(), b'C')

        instance.rx_serial = None
        with patch('src.common.gateway.gateway.CriticalError', side_effect=lambda message: RuntimeError(message)):
            with self.assertRaisesRegex(RuntimeError, 'not been initialized'):
                instance.read_serial()

    def test_initial_missing_usb_or_configured_uart_retains_popup_reason_in_exit(self) -> None:
        """Startup fails promptly rather than spinning forever for an absent adapter."""
        for use_usb in (True, False):
            with self.subTest(use_usb=use_usb):
                instance = gateway()
                instance.settings.session_usb_serial_adapter = use_usb
                with (patch.object(os, 'listdir', return_value=[]), patch('builtins.print'),
                      self.assertRaises(SystemExit) as failure):
                    instance.establish_serial()
                self.assertEqual(failure.exception.code, 1)
                self.assertIsInstance(failure.exception.__cause__, SerialInterfaceError)
                self.assertEqual(str(failure.exception.__cause__), SerialInterfaceError.DISCONNECTED)

    def test_open_failure_uses_active_groups_at_startup_and_during_recovery(self) -> None:
        """Group-aware messages reach both the GUI startup signal and runtime IPC path."""
        for connected_once in (False, True):
            for groups, expected in (([275], SerialInterfaceError.DISCONNECTED),
                                      ([], SerialInterfaceError.OPEN_FAILED)):
                with self.subTest(connected_once=connected_once, groups=groups):
                    instance = gateway()
                    instance._serial_connected_once = connected_once
                    handle = MagicMock(port='/dev/ttyUSB0')
                    with (patch.object(os, 'listdir', return_value=['ttyUSB0']),
                          patch('src.common.gateway.gateway.grp.getgrnam', return_value=SimpleNamespace(gr_gid=275)),
                          patch.object(os, 'getgroups', return_value=groups),
                          patch.object(os, 'getegid', return_value=1000),
                          patch('src.common.gateway.gateway.time.sleep'), patch('builtins.print'),
                          patch('src.common.gateway.gateway.serial.Serial', side_effect=[SerialException('open failed'), handle])):
                        if connected_once:
                            instance.establish_serial()
                            self.assertEqual(cast(MagicMock, instance.serial_events.put).call_args_list,
                                             [call((expected, '')), call(('', '/dev/ttyUSB0'))])
                            self.assertIs(instance.tx_serial, handle)
                        else:
                            with self.assertRaises(SystemExit) as failure:
                                instance.establish_serial()
                            self.assertIsInstance(failure.exception.__cause__, SerialInterfaceError)
                            self.assertEqual(str(failure.exception.__cause__), expected)

    def test_runtime_open_failure_retries_without_ending_worker_or_spamming_events(self) -> None:
        """Retain automatic recovery after permissions or intermittent open failures."""
        instance = gateway()
        instance._serial_connected_once = True
        old_handle = MagicMock(port='/dev/ttyUSB0')
        instance.tx_serial = instance.rx_serial = old_handle
        replacement = MagicMock(port='/dev/ttyUSB1')
        with (patch.object(os, 'listdir', return_value=['ttyUSB1']),
              patch('src.common.gateway.gateway.serial_open_failure_message', return_value=SerialInterfaceError.OPEN_FAILED),
              patch('src.common.gateway.gateway.time.sleep') as sleep,
              patch('src.common.gateway.gateway.serial.Serial',
                    side_effect=[SerialException('denied'), OSError('unavailable'), replacement]) as open_serial):
            instance.establish_serial()
        old_handle.close.assert_called_once_with()
        self.assertIs(instance.tx_serial, replacement)
        self.assertIs(instance.rx_serial, replacement)
        self.assertEqual(open_serial.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(cast(MagicMock, instance.serial_events.put).call_args_list,
                         [call((SerialInterfaceError.OPEN_FAILED, '')), call(('', '/dev/ttyUSB1'))])

    def test_replacing_serial_ignores_close_failure_without_reporting_false_recovery(self) -> None:
        """A broken old handle must not prevent reopening or invent a recovery event."""
        for error in (SerialException('disconnected'), OSError('device removed')):
            with self.subTest(error=error):
                instance = gateway()
                old_handle = MagicMock()
                old_handle.close.side_effect = error
                instance.tx_serial = instance.rx_serial = old_handle
                replacement = MagicMock(port='/dev/ttyUSB1')
                with (patch.object(instance, 'search_serial_interface', return_value='/dev/ttyUSB1'),
                      patch('src.common.gateway.gateway.serial.Serial', return_value=replacement) as open_serial):
                    instance.establish_serial()
                old_handle.close.assert_called_once_with()
                open_serial.assert_called_once_with('/dev/ttyUSB1', instance.settings.session_serial_baudrate, timeout=0)
                self.assertIs(instance.tx_serial, replacement)
                self.assertIs(instance.rx_serial, replacement)
                self.assertTrue(instance._serial_connected_once)
                cast(MagicMock, instance.serial_events.put).assert_not_called()

    def test_runtime_missing_interface_waits_and_recovers_with_one_disconnection_event(self) -> None:
        """Both auto USB and configured UART recovery wait without exhausting the CPU."""
        for use_usb, name in ((True, 'ttyUSB2'), (False, 'ttyAMA0')):
            with self.subTest(use_usb=use_usb):
                instance = gateway()
                instance._serial_connected_once = True
                instance.settings.session_usb_serial_adapter = use_usb
                instance.settings.built_in_serial_interface = name
                handle = MagicMock(port=f'/dev/{name}')
                with (patch.object(os, 'listdir', side_effect=[[], [], [name]]),
                      patch('src.common.gateway.gateway.time.sleep') as sleep,
                      patch('src.common.gateway.gateway.serial.Serial', return_value=handle)):
                    instance.establish_serial()
                self.assertIs(instance.tx_serial, handle)
                self.assertEqual(sleep.call_count, 2)
                self.assertEqual(cast(MagicMock, instance.serial_events.put).call_args_list,
                                 [call((SerialInterfaceError.DISCONNECTED, '')), call(('', f'/dev/{name}'))])

    def test_forked_worker_delivers_serial_failure_to_parent_gateway(self) -> None:
        """Use the real IPC queue to verify error delivery across the production process boundary."""
        instance = gateway()
        context = multiprocessing.get_context('fork')
        instance.serial_events = context.Queue()
        worker = context.Process(target=instance._report_serial_error,
                                 args=(SerialInterfaceError.DISCONNECTED,))
        try:
            worker.start()
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(worker.exitcode, 0)
            self.assertEqual(instance.drain_serial_events(), [(SerialInterfaceError.DISCONNECTED, '')])
            self.assertEqual(instance.drain_serial_events(), [])
        finally:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=1)
            worker.close()
            instance.serial_events.close()
            instance.serial_events.join_thread()

    @patch('src.common.gateway.gateway.subprocess.Popen')
    def test_qubes_output_selects_program_specific_policy_and_ascii85_payload(self, mock_popen: Mock) -> None:
        """Send byte-safe qrexec payloads to the correct VM and policy pair."""
        cases = ((ProgramID.TX, QubesLiterals.QUBES_NET_VM_NAME, QubesLiterals.QUBES_SRC_NET_POLICY),
                 (ProgramID.RP, QubesLiterals.QUBES_DST_VM_NAME, QubesLiterals.QUBES_NET_DST_POLICY))

        for program_id, target_vm, policy in cases:
            with self.subTest(program_id=program_id):
                mock_popen.reset_mock()
                instance = gateway(program_id=program_id, qubes=True)
                process = MagicMock()
                mock_popen.return_value = process
                instance.send_over_qrexec(b'packet')

                mock_popen.assert_called_once_with(['/usr/bin/qrexec-client-vm', target_vm, policy],
                                                   stdin=subprocess.PIPE,
                                                   stdout=subprocess.DEVNULL,
                                                   stderr=subprocess.DEVNULL)
                process.communicate.assert_called_once_with(base64.b85encode(b'packet'))

    @patch('src.common.gateway.gateway.time.sleep')
    @patch('src.common.gateway.gateway.ensure_dir')
    @patch('src.common.gateway.gateway.read_oldest_buffer_file', return_value=(base64.b85encode(b'packet'), 'packet.1'))
    @patch.object(os, 'listdir', side_effect=[[], [f'{QubesLiterals.QUBES_BUFFER_INCOMING_PACKET}.1']])
    def test_qubes_input_waits_for_matching_file_and_rejects_invalid_encoding(self, _listdir: Mock, read_oldest: Mock,
                                                                               ensure_directory: Mock, sleep: Mock) -> None:
        """Wait for the configured packet prefix before decoding the oldest entry."""
        instance = gateway(qubes=True)
        self.assertEqual(instance.read_qubes_buffer_file(), b'packet')
        ensure_directory.assert_called_once_with(QubesLiterals.QUBES_BUFFER_INCOMING_DIR)
        read_oldest.assert_called_once_with(QubesLiterals.QUBES_BUFFER_INCOMING_DIR,
                                            QubesLiterals.QUBES_BUFFER_INCOMING_PACKET,
                                            QubesLimits.BUFFER_FILE_BYTES)
        sleep.assert_called_once_with(0.001)

        with patch.object(os, 'listdir', return_value=[f'{QubesLiterals.QUBES_BUFFER_INCOMING_PACKET}.2']), \
                patch('src.common.gateway.gateway.read_oldest_buffer_file', return_value=(b'not valid', 'packet.2')), \
                patch('src.common.gateway.gateway.base64.b85decode', side_effect=ValueError):
            with self.assertRaisesRegex(SoftError, 'invalid Base85'):
                instance.read_qubes_buffer_file()

    def test_reed_solomon_and_qubes_error_detection_cover_success_and_failures(self) -> None:
        """Use serial error correction and the separate Qubes checksum framing."""
        checksum_gateway = gateway(qubes=True)
        framed = checksum_gateway.add_error_correction(b'packet')
        self.assertEqual(framed, b'packet' + hashlib.blake2b(b'packet', digest_size=FieldLength.PACKET_CHECKSUM).digest())
        self.assertEqual(checksum_gateway.detect_errors(base64.b85encode(framed)), b'packet')
        with self.assertRaisesRegex(SoftError, 'invalid checksum') as context:
            checksum_gateway.detect_errors(base64.b85encode(b'packet' + bytes(FieldLength.PACKET_CHECKSUM)))
        self.assertTrue(context.exception.bold)

        rs_gateway = gateway(error_correction=2)
        rs_gateway.rs.encode.return_value = b'encoded'
        rs_gateway.rs.decode.return_value = (b'decoded', 0)

        self.assertEqual(rs_gateway.add_error_correction(b'packet'), b'encoded')
        self.assertEqual(rs_gateway.detect_errors(b'encoded'), b'decoded')

        rs_gateway.rs.decode.side_effect = ReedSolomonError

        with self.assertRaisesRegex(SoftError, 'Reed-Solomon failed') as context:
            rs_gateway.detect_errors(b'corrupt', output=False)
        self.assertTrue(context.exception.bold)
        self.assertFalse(context.exception.output)

        qubes_gateway = gateway(qubes=True, error_correction=2)
        qubes_gateway.rs.encode.return_value = b'ignored'
        self.assertNotEqual(qubes_gateway.add_error_correction(b'packet'), b'ignored')
        self.assertEqual(qubes_gateway.detect_errors(base64.b85encode(framed)), b'packet')
        with patch('src.common.gateway.gateway.base64.b85decode', side_effect=ValueError):
            with self.assertRaisesRegex(SoftError, 'invalid Base85') as context:
                qubes_gateway.detect_errors(b'invalid', output=False)
        self.assertFalse(context.exception.output)

    def test_real_reed_solomon_repairs_each_chunk_at_the_configured_error_limit(self) -> None:
        """Recover the original binary packet when every chunk has the maximum correctable errors."""
        packet = bytes(range(256)) * 3
        for error_limit in (1, 5):
            with self.subTest(error_limit=error_limit):
                instance = gateway(error_correction=error_limit)
                instance.rs = RSCodec(2 * error_limit)
                framed = instance.add_error_correction(packet)
                self.assertEqual(framed, bytes(instance.rs.encode(packet)))
                damaged = bytearray(framed)
                for chunk_start in range(0, len(damaged), instance.rs.nsize):
                    for offset in range(error_limit):
                        damaged[chunk_start + offset] ^= 0xff

                recovered = instance.detect_errors(bytes(damaged))
                self.assertIsInstance(recovered, bytes)
                self.assertEqual(recovered, packet)

    def test_real_reed_solomon_failure_becomes_a_gateway_soft_error(self) -> None:
        """Report an uncorrectable codeword using the Gateway's user-facing error boundary."""
        instance = gateway(error_correction=2)
        instance.rs = RSCodec(4)
        damaged = bytearray(instance.add_error_correction(b'packet'))
        for index in range(3):
            damaged[index] ^= 0xff
        with self.assertRaisesRegex(SoftError, 'Reed-Solomon failed') as failure:
            instance.detect_errors(bytes(damaged), output=False)
        self.assertTrue(failure.exception.bold)
        self.assertFalse(failure.exception.output)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Local Socket I/O                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestGatewayLocalSocketIO(unittest.TestCase):
    """Test local-test socket setup, profile offsets, and reconnection."""

    def test_server_socket_uses_relay_or_receiver_listener_and_always_closes(self) -> None:
        """Accept a local connection on the correct endpoint for each role."""
        for program_id in (ProgramID.RP, ProgramID.RX):
            with self.subTest(program_id=program_id):
                instance   = gateway(program_id=program_id, local_test_profile=3)
                listener   = MagicMock()
                connection = MagicMock()

                listener.accept.return_value = connection
                with patch.object(multiprocessing.connection, 'Listener', return_value=listener) as listener_constructor:
                    instance.server_establish_socket()
                base_socket = SocketNumber.RP_LISTEN if program_id == ProgramID.RP else SocketNumber.DST_LISTEN
                listener_constructor.assert_called_once_with((NetworkLiterals.LOCALHOST, base_socket + 20))
                self.assertIs(instance.rx_socket, connection)
                listener.close.assert_called_once_with()

        with patch.object(multiprocessing.connection, 'Listener', side_effect=KeyboardInterrupt), \
                patch('src.common.gateway.gateway.graceful_exit') as exit_program:
            gateway(program_id=ProgramID.RX).server_establish_socket()
        exit_program.assert_called_once_with()

    @patch('src.common.gateway.gateway.time.sleep')
    def test_client_socket_retries_refused_and_socket_errors_for_all_endpoint_modes(self, _sleep: Mock) -> None:
        """Retry transient local-test connection failures before retaining a client."""
        cases = ((ProgramID.TX, False, SocketNumber.RP_LISTEN),
                 (ProgramID.TX, True,  SocketNumber.SRC_DD_LISTEN),
                 (ProgramID.RP, False, SocketNumber.DST_LISTEN),
                 (ProgramID.RP, True, SocketNumber.DST_DD_LISTEN))

        for program_id, diode, base_socket in cases:
            with self.subTest(program_id=program_id, diode=diode):
                instance = gateway(program_id=program_id, data_diode_sockets=diode, local_test_profile=2)
                connection = MagicMock()
                with patch.object(multiprocessing.connection, 'Client',
                           side_effect=[ConnectionRefusedError, socket.error, connection]) as client:
                    instance.client_establish_socket()
                self.assertIs(instance.tx_socket, connection)
                client.assert_has_calls(3 * [call((NetworkLiterals.LOCALHOST, base_socket + 10))])

        with patch.object(multiprocessing.connection, 'Client', side_effect=KeyboardInterrupt), \
                patch('src.common.gateway.gateway.graceful_exit') as exit_program:
            gateway().client_establish_socket()
        exit_program.assert_called_once_with()

    def test_profile_socket_number_offsets_each_local_testing_profile(self) -> None:
        """Reserve a ten-port block for every local testing profile."""
        self.assertEqual(gateway()._profile_socket_number(SocketNumber.RP_LISTEN),
                         SocketNumber.RP_LISTEN)
        self.assertEqual(gateway(local_test_profile=4)._profile_socket_number(SocketNumber.RP_LISTEN),
                         SocketNumber.RP_LISTEN + 30)

    def test_socket_read_returns_packets_and_reopens_after_disconnects(self) -> None:
        """Keep reading after interrupt, EOF, or OS-level socket failure."""
        instance = gateway(local_testing_mode=True)
        instance.rx_socket = MagicMock(recv=Mock(side_effect=[KeyboardInterrupt, b'packet']))
        self.assertEqual(instance.read_socket(), b'packet')

        for exception in (EOFError, OSError):
            with self.subTest(exception=exception):
                replacement                      = MagicMock(recv=Mock(return_value=b'reconnected'))
                instance.rx_socket               = MagicMock(recv=Mock(side_effect=exception))
                instance.server_establish_socket = Mock(side_effect=lambda: setattr(instance, 'rx_socket', replacement))
                self.assertEqual(instance.read_socket(), b'reconnected')
                instance.server_establish_socket.assert_called_once_with()

        instance.rx_socket = None
        with patch('src.common.gateway.gateway.CriticalError', side_effect=lambda message: RuntimeError(message)):
            with self.assertRaisesRegex(RuntimeError, 'not been initialized'):
                instance.read_socket()


class TestRelayBufferKeyBootstrap(unittest.TestCase):
    """Test Relay bootstrap recognition and unnumbered output."""

    def test_recognize_raw_and_qubes_keys_and_reject_invalid_encoding(self) -> None:
        """Recognize the bootstrap header before interpreting a packet counter."""
        packet = DatagramHeader.RELAY_BUFFER_KEY + b'key'
        self.assertTrue(is_relay_buffer_key_packet(packet))
        self.assertTrue(is_relay_buffer_key_packet(base64.b85encode(packet), qubes=True))
        self.assertFalse(is_relay_buffer_key_packet(b'other'))
        self.assertFalse(is_relay_buffer_key_packet(b' ', qubes=True))

    def test_write_buffer_key_bypasses_counter_and_cache(self) -> None:
        """Send bootstrap bytes directly even when caching is requested."""
        instance = gateway()
        datagram = Mock(spec=DatagramRelayBufferKey)
        datagram.to_txp_rep_bytes.return_value = b'bootstrap'
        send = Mock()
        setattr(instance, '_Gateway__send_packet', send)
        with patch('src.common.gateway.gateway.allocate_packet_number') as allocate:
            self.assertEqual(instance.write(datagram, cache_packet=True), 0)
        send.assert_called_once_with(b'bootstrap')
        allocate.assert_not_called()


class TestGatewaySerialOutputs(unittest.TestCase):
    """Test independent output lanes and logical packet health accounting."""

    def test_constructor_selects_configured_readers_outputs_and_simulator_links(self) -> None:
        """Defer receive and simulator setup while opening configured send lanes."""
        interface = SerialInterfaceSettings('/dev/ttyUSB0', 'Primary', True)
        for role, local_link, expected in ((ProgramID.RX, None, 0),
                                          (ProgramID.TX, None, 1),
                                          (ProgramID.RP, None, 1),
                                          (ProgramID.TX, Mock(), 0)):
            with self.subTest(role=role, local_link=local_link):
                arguments = replace(launch_arguments(), local_test_output=local_link)
                settings  = SimpleNamespace(program_id=role, local_testing_mode=False, qubes=False,
                                            serial_interfaces=[interface], session_serial_error_correction=5)
                with (patch('src.common.gateway.gateway.GatewaySettings', return_value=settings),
                      patch.object(Gateway, 'establish_serial_outputs') as outputs,
                      patch.object(Gateway, 'establish_serial') as legacy):
                    Gateway(arguments)
                self.assertEqual(outputs.call_count, expected)
                legacy.assert_not_called()

    def test_open_and_close_outputs_preserve_healthy_lanes_and_clear_aliases(self) -> None:
        """Retain unavailable lanes for retry and close every available descriptor."""
        instance = gateway()
        first    = SerialInterfaceSettings('/dev/ttyUSB0', 'Primary', True)
        second   = SerialInterfaceSettings('/dev/ttyUSB1', 'Backup', True)
        disabled = SerialInterfaceSettings('/dev/ttyUSB2', '', False)

        instance.settings.serial_interfaces = [first, second, disabled]
        port = Mock()
        with patch('src.common.gateway.gateway.serial.Serial', side_effect=[port, OSError]) as open_port:
            instance.establish_serial_outputs()
        self.assertEqual(instance.serial_outputs, {first: port, second: None})
        self.assertIs(instance.tx_serial, port)
        self.assertTrue(instance._serial_connected_once)
        self.assertEqual(open_port.call_args_list,
                         [call(first.serial_interface, 115200, timeout=0, write_timeout=1.0),
                          call(second.serial_interface, 115200, timeout=0, write_timeout=1.0)])
        port.close.side_effect = SerialException
        instance.close_serial_outputs()
        self.assertIsNone(instance.serial_outputs)
        self.assertIsNone(instance.tx_serial)
        self.assertIsNone(instance.rx_serial)
        port.close.assert_called_once_with()
        instance.close_serial_outputs()

        with patch.object(instance, 'establish_serial_output', side_effect=[port, RuntimeError('startup')]):
            with self.assertRaisesRegex(RuntimeError, 'startup'):
                instance.establish_serial_outputs()
        self.assertIsNone(instance.serial_outputs)

        renamed = SerialInterfaceSettings(first.serial_interface, 'Renamed', True)
        for close_error in (None, OSError(), SerialException(), termios.error()):
            with self.subTest(close_error=close_error):
                retained = Mock()
                removed  = Mock()

                removed.close.side_effect = close_error
                instance.serial_outputs = {first:    cast(serial.Serial, cast(object, retained)),
                                           second:   cast(serial.Serial, cast(object, removed)),
                                           disabled: None}
                instance.settings.serial_interfaces = [renamed]
                instance.serial_failure_counts = {second.serial_interface: 3}
                instance.serial_failed_ports = {second.serial_interface}
                instance.serial_send_successes = {second.serial_interface}
                instance.refresh_serial_outputs()
                self.assertEqual(instance.serial_outputs, {renamed: retained})
                self.assertIs(instance.tx_serial, retained)
                removed.close.assert_called_once_with()
                retained.close.assert_not_called()
                self.assertFalse(instance.serial_failure_counts)
                self.assertFalse(instance.serial_failed_ports)
                self.assertFalse(instance.serial_send_successes)
                instance.settings.serial_interfaces = [disabled]
                instance.refresh_serial_outputs()
                self.assertEqual(instance.serial_outputs, {})
                self.assertIsNone(instance.tx_serial)
                retained.close.assert_called_once_with()
                instance.settings.serial_interfaces = [second]
                instance.refresh_serial_outputs()
                self.assertEqual(instance.serial_outputs, {second: None})

    def test_write_copy_reopens_drains_and_discards_failed_output(self) -> None:
        """Bound writes and drain waits, then discard failed bytes before closing."""
        instance  = gateway()
        interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
        for failure in ('none', 'short', 'timeout', 'write', 'termios', 'open'):
            with self.subTest(failure=failure):
                port = Mock()
                port.write.return_value = 4 if failure != 'short' else 1
                type(port).out_waiting = unittest.mock.PropertyMock(side_effect=[1, 0])
                if failure in ('write', 'termios'):
                    error = termios.error if failure == 'termios' else OSError
                    port.write.side_effect = error
                    port.reset_output_buffer.side_effect = error
                    port.close.side_effect = error
                start = Mock()
                with (patch.object(instance, 'establish_serial_output',
                                   side_effect=OSError if failure == 'open' else None,
                                   return_value=port) as reopen,
                      patch('src.common.gateway.gateway.time.monotonic', side_effect=[0.0, 2.0 if failure == 'timeout' else 0.0]),
                      patch('src.common.gateway.gateway.time.sleep')):
                    result = instance.write_serial_copy(interface, None, b'wire', start)
                start.wait.assert_called_once_with()
                reopen.assert_called_once_with(interface)
                if failure == 'none':
                    self.assertIs(result, port)
                    self.assertAlmostEqual(port.write_timeout, 1.0 + 40 / 115200)
                    port.close.assert_not_called()
                else:
                    self.assertIsNone(result)
                    if failure != 'open':
                        port.reset_output_buffer.assert_called_once_with()
                        port.close.assert_called_once_with()

        port = Mock(out_waiting=0)
        port.write.return_value = 4
        self.assertIs(instance.write_serial_copy(interface, port, b'wire', Mock()), port)

    def test_broadcast_collects_lane_results_and_aborts_interrupted_submission(self) -> None:
        """Keep successful lanes when a sibling fails and abort incomplete startup."""
        instance = gateway()
        first    = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
        second   = SerialInterfaceSettings('/dev/ttyUSB1', '', True)
        port     = Mock()
        with patch.object(instance.settings, GatewaySettings.refresh_serial_interfaces.__name__, return_value=True):
            instance.send_serial_copies(b'wire')
        instance.serial_outputs = {first: cast(serial.Serial, cast(object, port)), second: None}
        with (patch.object(instance, 'write_serial_copy', side_effect=[port, None]) as write,
              patch('src.common.gateway.gateway.time.sleep') as sleep):
            instance.send_serial_copies(b'wire')
        self.assertEqual(write.call_count, 2)
        self.assertEqual(instance.serial_outputs, {first: port, second: None})
        self.assertEqual(instance.serial_send_successes, {first.serial_interface})
        self.assertIs(instance.tx_serial, port)
        sleep.assert_called_once_with(0.01)
        with (patch('src.common.gateway.gateway.ThreadPoolExecutor') as executor,
              patch('src.common.gateway.gateway.Barrier') as barrier):
            executor.return_value.__enter__.return_value.submit.side_effect = RuntimeError('thread startup')
            with self.assertRaisesRegex(RuntimeError, 'thread startup'):
                instance.send_serial_copies(b'wire')
        barrier.return_value.abort.assert_called_once_with()

    def test_health_counts_attempts_reports_threshold_once_and_reports_recovery(self) -> None:
        """Count logical attempts and publish only failure or recovery transitions."""
        instance = gateway()
        first    = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
        disabled = SerialInterfaceSettings('/dev/ttyUSB1', '', False)
        instance.settings.serial_interfaces = [first, disabled]
        instance.record_serial_attempt([disabled], set(), direction='Output')
        settings = SimpleNamespace(dead_interface_notification_delay_s=20, dead_interface_packet_thld=2)
        instance.configure_serial_notifications(cast(Settings, cast(object, settings)))
        self.assertEqual(instance.dead_interface_notification_delay_s.value, 20)
        for _ in range(3):
            instance.record_serial_attempt([first, disabled], set(), direction='Input')
        self.assertEqual(instance.serial_failure_counts, {first.serial_interface: 3})
        self.assertEqual(instance.serial_health_events.get_nowait(), ('Input', first.serial_interface, True))
        self.assertTrue(instance.serial_health_events.empty())
        instance.record_serial_attempt([first], {first.serial_interface}, direction='Input')
        self.assertEqual(instance.serial_health_events.get_nowait(), ('Input', first.serial_interface, False))
        self.assertEqual(instance.serial_failure_counts[first.serial_interface], 0)
        instance.record_serial_attempt([first], {first.serial_interface}, direction='Input')
        self.assertTrue(instance.serial_health_events.empty())
        instance.finish_serial_send()
        instance.serial_outputs = {first: cast(O[serial.Serial], cast(object, Mock()))}
        instance.serial_send_successes.add(first.serial_interface)
        instance.finish_serial_send()
        self.assertFalse(instance.serial_send_successes)
        self.assertEqual(instance.serial_failure_counts[first.serial_interface], 0)
        instance.settings.serial_interfaces = []
        instance.record_serial_attempt([first], set(), direction='Input')
        self.assertFalse(instance.serial_failure_counts)
        self.assertFalse(instance.serial_failed_ports)
        self.assertEqual(instance.serial_health_events.get_nowait(), ('Input', first.serial_interface, False))
        instance.local_test_input = Mock()
        instance.record_serial_attempt([first], set(), direction='Input')
        self.assertEqual(instance.serial_failure_counts[first.serial_interface], 1)

    def test_packet_output_routes_to_simulator_or_serial_and_finishes_bootstrap(self) -> None:
        """Finish unnumbered bootstrap health immediately and numbered sends once."""
        instance = gateway()
        instance.local_test_output = Mock()
        with patch.object(instance, 'send_local_copies') as local:
            instance.send_numbered_packet(b'packet')
        local.assert_called_once_with(instance.add_error_correction(b'packet'))
        instance.local_test_output = None
        instance.serial_outputs    = {}
        with (patch.object(instance, 'send_serial_copies') as serial_send,
              patch.object(instance, 'finish_serial_send') as finish):
            for packet in (DatagramHeader.LOCAL_KEY + b'key', DatagramHeader.RELAY_BUFFER_KEY + b'key', b'numbered'):
                private_method(instance, '_Gateway__send_packet')(packet)
            self.assertEqual(finish.call_count, 2)
            instance.send_numbered_packet(b'numbered')
        self.assertEqual(serial_send.call_count, 4)
        self.assertEqual(finish.call_count, 3)


class TestGatewaySerialReaders(unittest.TestCase):
    """Test receiver worker lifetimes, collection, and cleanup after failures."""

    def test_read_copy_retries_interruptions_and_reconnects_the_selected_interface(self) -> None:
        """Discard failed reads without switching the configured device."""
        instance  = gateway()
        interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
        with self.assertRaises(SystemExit):
            instance.read_serial_copy(interface)
        instance.rx_serial = Mock()
        copy = SerialPacketCopy(interface, b'wire', 1, 2)
        with (patch('src.common.gateway.gateway.read_serial_copy',
                    side_effect=[EOFError, KeyboardInterrupt, OSError, copy]) as read,
              patch.object(instance, 'establish_serial') as reconnect):
            self.assertEqual(instance.read_serial_copy(interface), copy)
        reconnect.assert_called_once_with(interface)
        self.assertEqual(read.call_count, 4)

    def test_reader_skips_disabled_interfaces_and_closes_owned_ports_on_exit(self) -> None:
        """Publish each observed copy and release descriptors even after failure."""
        for has_port, close_error in ((True, False), (True, True), (False, False)):
            with self.subTest(has_port=has_port, close_error=close_error):
                instance  = gateway()
                interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
                port      = Mock()
                if close_error:
                    port.close.side_effect = OSError
                instance.tx_serial = port if has_port else None

                copies = Mock()
                copy   = SerialPacketCopy(interface, b'wire', 1, 2)
                with (patch('src.common.gateway.gateway.signal.signal'),
                      patch.object(instance, 'establish_serial') as establish,
                      patch.object(instance, 'read_serial_copy', side_effect=[copy, RuntimeError('stop')])):
                    with self.assertRaisesRegex(RuntimeError, 'stop'):
                        instance.read_serial_copies(copies, interface)
                copies.put.assert_called_once_with(copy)
                establish.assert_called_once_with(interface)
                self.assertIsNone(instance.tx_serial)
                self.assertIsNone(instance.rx_serial)
                if has_port:
                    port.close.assert_called_once_with()
        with patch.object(instance, 'establish_serial') as establish:
            instance.read_serial_copies(copies, SerialInterfaceSettings('/dev/ttyUSB0', '', False))
        establish.assert_not_called()

    def test_collector_validates_limits_and_preserves_history_between_deliveries(self) -> None:
        """Forward decoded deliveries and raw errors with separate receipt times."""
        instance = gateway()
        copies, packets, replays = Mock(), Mock(), Mock(value=2)
        with patch('src.common.gateway.gateway.signal.signal'):
            for window, history in ((0, 1), (1, 0)):
                with self.assertRaises(ValueError):
                    instance.collect_serial_packets(copies, packets, replays,
                                                    grouping_window_ns=window, delivery_history_size=history)
            with (patch('src.common.gateway.gateway.receive_serial_packet',
                        side_effect=[b'good', b'bad', RuntimeError('stop')]) as receive,
                  patch('src.common.gateway.gateway.SerialReceiveHealth') as health):
                with self.assertRaisesRegex(RuntimeError, 'stop'):
                    instance.collect_serial_packets(copies, packets, replays,
                                                    grouping_window_ns=10, delivery_history_size=3)
        self.assertEqual([item.args[0][1] for item in packets.put.call_args_list], [b'good', b'bad'])
        self.assertTrue(all(isinstance(item.args[0][0], datetime) for item in packets.put.call_args_list))
        first, second = receive.call_args_list[:2]
        self.assertIs(first.args[2], second.args[2])
        self.assertIs(first.args[3], second.args[3])
        self.assertEqual(first.args[3].maxlen, 3)
        health.assert_called_once_with(instance, replays, 10)

    def test_reader_startup_filters_disabled_lanes_and_cleans_partial_failures(self) -> None:
        """Stop every created handle when starting a later reader fails."""
        first    = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
        disabled = SerialInterfaceSettings('/dev/ttyUSB1', '', False)
        for local, fail in ((False, False), (False, True), (True, False), (True, True)):
            with self.subTest(local=local, fail=fail):
                instance = gateway()
                instance.settings.serial_interfaces = [first, disabled]
                if local:
                    instance.local_test_input = Mock(interfaces=[first, disabled])
                copies = Mock()
                with (patch('src.common.gateway.gateway.Process') as process,
                      patch.object(instance, Gateway.stop_serial_readers.__name__) as stop_serial,
                      patch.object(instance, Gateway.stop_local_readers.__name__) as stop_local):
                    if fail:
                        process.return_value.start.side_effect = RuntimeError('startup')
                        with self.assertRaisesRegex(RuntimeError, 'startup'):
                            instance.start_serial_readers(copies)
                        (stop_local if local else stop_serial).assert_called_once_with([process.return_value])
                    else:
                        self.assertEqual(instance.start_serial_readers(copies), [process.return_value])
                    process.assert_called_once_with(name='serial_reader:/dev/ttyUSB0',
                                                    target=instance.read_local_copies if local else instance.read_serial_copies,
                                                    args=(copies, first))

    def test_stop_and_liveness_checks_handle_running_dead_and_unstarted_readers(self) -> None:
        """Reap all started readers and force-kill a reader that ignores termination."""
        running = Mock(pid=1)
        running.is_alive.side_effect = [True, True]

        dead      = Mock(pid=2, **{'is_alive.return_value': False})
        unstarted = Mock(pid=None)
        Gateway.stop_serial_readers([running, dead, unstarted])
        running.terminate.assert_called_once_with()
        running.kill.assert_called_once_with()
        self.assertEqual(running.join.call_count, 2)
        dead.terminate.assert_not_called()
        unstarted.join.assert_not_called()
        for reader in (running, dead, unstarted):
            reader.close.assert_called_once_with()
        Gateway.check_serial_readers([Mock(**{'is_alive.return_value': True})])
        with self.assertRaisesRegex(RuntimeError, 'exit code: 0'):
            Gateway.check_serial_readers([Mock(exitcode=0, **{'is_alive.return_value': False})])

    def test_receiver_validates_before_allocating_workers(self) -> None:
        """Return on shutdown or no enabled lanes and reject invalid limits."""
        instance = gateway()
        with patch('src.common.gateway.gateway.Queue') as queue:
            instance.run_serial_receiver(Mock(), lambda: True, Mock(),
                                         grouping_window_ns=0, delivery_history_size=0)
            instance.run_serial_receiver(Mock(), lambda: False, Mock(),
                                         grouping_window_ns=1, delivery_history_size=1)
            for window, history in ((0, 1), (1, 0)):
                with self.assertRaises(ValueError):
                    instance.run_serial_receiver(Mock(), lambda: False, Mock(),
                                                 grouping_window_ns=window, delivery_history_size=history)
        queue.assert_not_called()

    def test_receiver_monitors_workers_and_cleans_every_startup_and_shutdown_path(self) -> None:
        """Keep queue disposal and collector cleanup independent of reader failures."""
        for mode in ('normal', 'local', 'changed', 'dead collector', 'stubborn', 'unstarted', 'start failure', 'reader failure'):
            with self.subTest(mode=mode):
                instance = gateway()
                instance.settings.serial_interfaces = [SerialInterfaceSettings('/dev/ttyUSB0', '', True)]
                if mode == 'local':
                    instance.local_test_input = Mock()
                collector = Mock(pid=None if mode == 'unstarted' else 1, exitcode=0)
                collector.is_alive.side_effect = ([False, False, False] if mode == 'dead collector'
                                                  else [True, True, mode == 'stubborn'])
                if mode in ('unstarted', 'start failure'):
                    collector.start.side_effect = RuntimeError('startup')
                stop = Mock(side_effect=[False, False, True])
                with (patch.object(instance.settings, GatewaySettings.refresh_serial_interfaces.__name__, return_value=mode == 'changed'),
                      patch('src.common.gateway.gateway.Queue') as queue,
                      patch('src.common.gateway.gateway.Process', return_value=collector),
                      patch('src.common.gateway.gateway.time.sleep') as sleep,
                      patch.object(Gateway, 'start_serial_readers',
                                   side_effect=RuntimeError('readers') if mode == 'reader failure' else None,
                                   return_value=[]) as start,
                      patch.object(Gateway, 'stop_serial_readers') as stop_serial,
                      patch.object(Gateway, 'stop_local_readers') as stop_local,
                      patch.object(Gateway, 'refresh_serial_readers') as refresh):
                    if mode in ('dead collector', 'unstarted', 'start failure', 'reader failure'):
                        with self.assertRaises(RuntimeError):
                            instance.run_serial_receiver(Mock(), stop, Mock(),
                                                         grouping_window_ns=10, delivery_history_size=3)
                    else:
                        instance.run_serial_receiver(Mock(), stop, Mock(),
                                                     grouping_window_ns=10, delivery_history_size=3)
                        sleep.assert_called_once_with(0.1)
                    (stop_local if mode == 'local' else stop_serial).assert_called_once()
                    queue.return_value.close.assert_called_once_with()
                    queue.return_value.join_thread.assert_called_once_with()
                collector.close.assert_called_once_with()
                if mode == 'stubborn':
                    collector.kill.assert_called_once_with()
                if mode == 'unstarted':
                    collector.join.assert_not_called()
                if mode in ('local', 'changed'):
                    refresh.assert_called_once_with(queue.return_value, [])
                if mode in ('unstarted', 'start failure'):
                    start.assert_not_called()


class TestGatewayLocalCopies(unittest.TestCase):
    """Test packet-scoped simulator connections and live interface changes."""

    def test_close_outputs_releases_every_inherited_connection(self) -> None:
        """Close cached writers before clearing the receive process's aliases."""
        instance = gateway()
        connections = [Mock(), Mock()]
        instance.local_outputs = {name: cast(LocalTestConnection, cast(object, connection))
                                  for name, connection in zip(('first', 'second'), connections)}
        instance.close_local_outputs()
        for connection in connections:
            connection.close.assert_called_once_with()
        self.assertEqual(instance.local_outputs, {})

    def test_write_copy_reuses_or_connects_and_retries_after_connection_failure(self) -> None:
        """Release each successful writer and close failed cached connections."""
        interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
        for mode in ('new', 'cached', 'send failure', 'connect failure', 'disabled'):
            with self.subTest(mode=mode):
                instance = gateway()
                instance.local_test_output = Mock(interfaces=[] if mode == 'disabled' else [interface])

                connection = MagicMock(spec=LocalTestConnection)
                failed     = MagicMock(spec=LocalTestConnection)

                failed.send.side_effect = EOFError
                if mode in ('cached', 'send failure'):
                    writer = failed if mode == 'send failure' else connection
                    instance.local_outputs[interface.serial_interface] = cast(LocalTestConnection, cast(object, writer))
                start = Mock()
                with (patch.object(multiprocessing.connection, 'Client',
                                   side_effect=[OSError, connection] if mode == 'connect failure' else None,
                                   return_value=connection) as connect,
                      patch('src.common.gateway.gateway.time.sleep') as sleep):
                    instance.write_local_copy(interface.serial_interface, b'wire', start)
                start.wait.assert_called_once_with()
                if mode == 'disabled':
                    connect.assert_not_called()
                    connection.send.assert_not_called()
                else:
                    connection.send.assert_called_once_with(b'wire')
                    connection.close.assert_called_once_with()
                if mode in ('send failure', 'connect failure'):
                    sleep.assert_called_once_with(0.1)
                if mode == 'send failure':
                    failed.close.assert_called_once_with()
                self.assertEqual(instance.local_outputs, {})

    def test_broadcast_prunes_disabled_writers_and_aborts_failed_thread_start(self) -> None:
        """Broadcast to enabled lanes and leave no workers blocked on a failed gate."""
        instance  = gateway()
        interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
        disabled  = SerialInterfaceSettings('/dev/ttyUSB1', '', False)

        old, active = MagicMock(spec=LocalTestConnection), MagicMock(spec=LocalTestConnection)
        instance.local_outputs = {'old': cast(LocalTestConnection, cast(object, old)),
                                  interface.serial_interface: cast(LocalTestConnection, cast(object, active))}
        link = Mock(interfaces=[interface, disabled])
        instance.local_test_output = link
        with (patch.object(instance, 'write_local_copy') as write,
              patch('src.common.gateway.gateway.time.sleep')):
            instance.send_local_copies(b'wire')
            self.assertEqual(write.call_args.args[:2], (interface.serial_interface, b'wire'))
            link.interfaces = []
            instance.send_local_copies(b'wire')
        old.close.assert_called_once_with()
        active.close.assert_called_once_with()
        link.interfaces = [interface]
        with (patch('src.common.gateway.gateway.ThreadPoolExecutor') as executor,
              patch('src.common.gateway.gateway.Barrier') as barrier):
            executor.return_value.__enter__.return_value.submit.side_effect = RuntimeError('startup')
            with self.assertRaisesRegex(RuntimeError, 'startup'):
                instance.send_local_copies(b'wire')
        barrier.return_value.abort.assert_called_once_with()

    def test_socket_reader_timestamps_frames_reaccepts_disconnects_and_rejects_nonbytes(self) -> None:
        """Keep a listener across connections and close each accepted connection."""
        for invalid in (False, True):
            with self.subTest(invalid=invalid):
                instance  = gateway()
                interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)

                instance.local_test_input = Mock()
                connection = Mock()
                connection.poll.side_effect = [False, True, True]
                connection.recv.side_effect = ['invalid'] if invalid else [b'wire', EOFError]
                copies = Mock()
                with (patch('src.common.gateway.gateway.signal.signal'),
                      patch('src.common.gateway.gateway.time.monotonic_ns', side_effect=[10, 20, 30]),
                      patch.object(multiprocessing.connection, 'Listener') as listener):
                    listener.return_value.__enter__.return_value.accept.side_effect = [connection, RuntimeError('stop')]
                    with self.assertRaisesRegex(ValueError if invalid else RuntimeError,
                                                'packet bytes' if invalid else 'stop'):
                        instance.read_local_copies(copies, interface)
                connection.close.assert_called_once_with()
                if invalid:
                    copies.put.assert_not_called()
                else:
                    copies.put.assert_called_once_with(SerialPacketCopy(interface, b'wire', 10, 20))

    def test_stop_local_readers_unlinks_owned_sockets_and_ignores_missing_paths(self) -> None:
        """Reap workers before removing socket names owned by those workers."""
        instance = gateway()
        link = Mock()
        instance.local_test_input = link
        readers = [Mock(), Mock()]
        readers[0].name = 'serial_reader:/dev/ttyUSB0'
        readers[1].name = 'serial_reader:/dev/ttyUSB1'
        with (patch.object(instance, 'stop_serial_readers') as stop,
              patch.object(os, 'unlink', side_effect=[None, FileNotFoundError]) as unlink):
            instance.stop_local_readers(readers)
        stop.assert_called_once_with(readers)
        self.assertEqual(link.address.call_args_list,
                         [call('/dev/ttyUSB0', 'output'), call('/dev/ttyUSB1', 'output')])
        self.assertEqual(unlink.call_count, 2)

    def test_refresh_retains_healthy_readers_and_starts_only_new_enabled_lanes(self) -> None:
        """Apply live interface selection without restarting unchanged readers."""
        for local in (False, True):
            with self.subTest(local=local):
                instance = gateway()
                first    = SerialInterfaceSettings('/dev/ttyUSB0', '', True)
                second   = SerialInterfaceSettings('/dev/ttyUSB1', '', True)
                disabled = SerialInterfaceSettings('/dev/ttyUSB2', '', False)

                instance.settings.serial_interfaces = [first, second, disabled]
                if local:
                    instance.local_test_input = Mock(interfaces=[first, second, disabled])

                old, healthy = Mock(), Mock()

                old.name     = 'serial_reader:removed'
                healthy.name = 'serial_reader:/dev/ttyUSB0'

                readers: list[multiprocessing.Process] = [old, healthy]
                copies = Mock()
                with (patch.object(instance, Gateway.stop_local_readers.__name__) as stop_local,
                      patch.object(instance, Gateway.stop_serial_readers.__name__) as stop_serial,
                      patch('src.common.gateway.gateway.Process') as process):
                    instance.refresh_serial_readers(copies, readers)
                (stop_local if local else stop_serial).assert_called_once_with([old])
                process.assert_called_once_with(name='serial_reader:/dev/ttyUSB1',
                                                target=instance.read_local_copies if local else instance.read_serial_copies,
                                                args=(copies, second))
                process.return_value.start.assert_called_once_with()
                self.assertEqual(readers, [healthy, process.return_value])


class TestGatewayReceiveFailures(unittest.TestCase):
    """Test boundary cases in serial decoding and configured-port recovery."""

    def test_short_reed_solomon_frame_is_rejected_before_decoding(self) -> None:
        """Reject frames containing parity alone without calling the codec."""
        instance = gateway(error_correction=2)
        codec    = Mock()

        instance.rs = codec
        with self.assertRaisesRegex(SoftError, 'Reed-Solomon failed'):
            instance.detect_errors(b'1234', output=False)
        codec.decode.assert_not_called()

    def test_configured_port_retries_without_publishing_legacy_serial_events(self) -> None:
        """Retain the selected lane through an open failure during recovery."""
        instance  = gateway()
        interface = SerialInterfaceSettings('/dev/ttyUSB0', '', True)

        instance._serial_connected_once = True
        port = Mock()
        with (patch('src.common.gateway.gateway.serial.Serial', side_effect=[OSError, port]),
              patch('src.common.gateway.gateway.time.sleep') as sleep,
              patch('src.common.gateway.gateway.serial_open_failure_message', return_value='disconnected'),
              patch.object(instance, '_report_serial_error') as report):
            instance.establish_serial(interface)
        self.assertIs(instance.rx_serial, port)
        sleep.assert_called_once_with(0.1)
        report.assert_not_called()
