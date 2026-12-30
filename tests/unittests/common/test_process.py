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

import signal
import sys
import unittest

from datetime import datetime
from types import SimpleNamespace
from typing import cast
from unittest.mock import MagicMock, mock_open, patch

from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.process import (configure_multiprocessing_start_method, platform_is_tails, process_gateway_reader,
                                process_serial_gateway_reader)
from src.common.queues import RelayQueue, RxQueue
from src.common.statics import Delay, OSIdentifier, ReplayLimits
from src.common.types_custom import BoolUnitTesting


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Gateway Reader                                │
# └───────────────────────────────────────────────────────────────────────────┘

class TestProcessGatewayReader(unittest.TestCase):
    """Test the one-iteration unit-test mode of the gateway reader."""

    @patch('src.common.process.datetime')
    def test_reader_enqueues_timestamped_gateway_data(self, mock_datetime: MagicMock) -> None:
        """Read one live datagram and pair it with the current timestamp."""
        timestamp = datetime(2026, 1, 2, 3, 4, 5)
        queue     = MagicMock()
        queues    = SimpleNamespace(from_gwr_to_dispatcher_datagrams=queue)
        gateway   = SimpleNamespace(test_run=False, read=MagicMock(return_value=b'datagram'))
        mock_datetime.now.return_value = timestamp

        process_gateway_reader(cast(RxQueue, cast(object, queues)),
                               cast(Gateway, cast(object, gateway)),
                               BoolUnitTesting(True))

        gateway.read.assert_called_once_with()
        queue.put.assert_called_once_with((timestamp, b'datagram'))

    @patch('src.common.process.time.sleep')
    def test_test_run_waits_without_reading(self, mock_sleep: MagicMock) -> None:
        """Avoid consuming a gateway transport while a test run is active."""
        queue   = MagicMock()
        queues  = SimpleNamespace(from_gwr_to_dispatcher_datagrams=queue)
        gateway = SimpleNamespace(test_run=True, read=MagicMock())

        process_gateway_reader(cast(RxQueue, cast(object, queues)),
                               cast(Gateway, cast(object, gateway)),
                               BoolUnitTesting(True))

        mock_sleep.assert_called_once_with(0.1)
        gateway.read.assert_not_called()
        queue.put.assert_not_called()

    @patch('src.common.process.datetime')
    def test_reader_ignores_transport_eof_and_continues_reading(self, mock_datetime: MagicMock) -> None:
        """Suppress an expected transport error before processing the next datagram."""
        timestamp = datetime(2026, 1, 2)
        queue     = MagicMock()
        queues    = SimpleNamespace(from_gwr_to_dispatcher_datagrams=queue)
        gateway   = SimpleNamespace(test_run=False, read=MagicMock(side_effect=[EOFError, b'recovered']))
        mock_datetime.now.return_value = timestamp

        process_gateway_reader(cast(RxQueue, cast(object, queues)),
                               cast(Gateway, cast(object, gateway)),
                               BoolUnitTesting(True))

        self.assertEqual(gateway.read.call_count, 2)
        queue.put.assert_called_once_with((timestamp, b'recovered'))

    @patch('src.common.process.datetime')
    @patch('builtins.print')
    def test_reader_recovers_from_visible_and_silent_soft_errors(self,
                                                               mock_print    : MagicMock,
                                                               mock_datetime : MagicMock
                                                               ) -> None:
        """Respect error visibility and enqueue only the next successful datagram."""
        timestamp = datetime(2026, 1, 2)
        mock_datetime.now.return_value = timestamp

        for queue_type in (RxQueue, RelayQueue):
            for output in (True, False):
                with self.subTest(program=queue_type.__name__, output=output):
                    mock_print.reset_mock()
                    queue    = MagicMock()
                    messages = MagicMock()
                    queues   = MagicMock(spec=queue_type, from_gwr_to_dispatcher_datagrams=queue)
                    gateway  = MagicMock(test_run=False)

                    if queue_type is RxQueue:
                        queues.receiver_system_messages = messages
                    else:
                        queues.relay_gui_log_messages = messages

                    gateway.read.side_effect = [SoftError('transport error', output=output), b'recovered']

                    process_gateway_reader(queues, gateway, BoolUnitTesting(True))

                    self.assertEqual(gateway.read.call_count, 2)
                    queue.put.assert_called_once_with((timestamp, b'recovered'))
                    if output:
                        messages.put_nowait.assert_called_once_with((timestamp, 'transport error'))
                    else:
                        messages.put_nowait.assert_not_called()
                    mock_print.assert_not_called()

    @patch('src.common.process.datetime')
    def test_live_reader_continues_after_a_successful_datagram(self, mock_datetime: MagicMock) -> None:
        """Keep reading successive gateway datagrams outside unit-test mode."""
        timestamps            = [datetime(2026, 1, 2), datetime(2026, 1, 3)]
        queue                 = MagicMock()
        queue.put.side_effect = [None, SystemExit]
        queues                = SimpleNamespace(from_gwr_to_dispatcher_datagrams=queue)
        gateway               = SimpleNamespace(test_run=False, read=MagicMock(side_effect=[b'first', b'second']))
        mock_datetime.now.side_effect = timestamps

        with self.assertRaises(SystemExit):
            process_gateway_reader(cast(RxQueue, cast(object, queues)),
                                   cast(Gateway, cast(object, gateway)),
                                   BoolUnitTesting(False))

        self.assertEqual(queue.put.call_args_list,
                         [unittest.mock.call((timestamps[0], b'first')),
                          unittest.mock.call((timestamps[1], b'second'))])


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Serial Gateway Reader                             │
# └───────────────────────────────────────────────────────────────────────────┘

class TestSerialGatewayReader(unittest.TestCase):
    """Test supervised receiver startup, shutdown, and inherited descriptor cleanup."""

    @patch('src.common.process.signal.signal')
    def test_enabled_reader_uses_transport_timing_and_restores_signal_handler(self, mock_signal: MagicMock) -> None:
        """Close inherited outputs and pass the selected replay and timing policy."""
        for local_testing in (False, True):
            with self.subTest(local_testing=local_testing):
                mock_signal.reset_mock()
                gateway = MagicMock()
                queues  = MagicMock()
                gateway.settings.serial_interfaces    = [MagicMock(enabled=True)]
                gateway.settings.tx_inter_packet_delay = 0.4

                gateway.local_test_input = MagicMock() if local_testing else None

                output = gateway.tx_serial
                process_serial_gateway_reader(queues, gateway)

                gateway.close_serial_outputs.assert_called_once_with()
                gateway.close_local_outputs.assert_called_once_with()
                output.close.assert_called_once_with()
                self.assertIsNone(gateway.tx_serial)
                self.assertIsNone(gateway.rx_serial)
                args, kwargs = gateway.run_serial_receiver.call_args
                self.assertIs(args[0], queues.from_gwr_to_dispatcher_datagrams)
                self.assertIs(args[2], queues.serial_replay_count)
                self.assertFalse(args[1]())
                mock_signal.call_args_list[0].args[1](signal.SIGTERM, None)
                self.assertTrue(args[1]())
                delay = Delay.LOCAL_TESTING_PACKET_DELAY if local_testing else 0.4
                self.assertEqual(kwargs, {'grouping_window_ns': int(delay * 500_000_000),
                                          'delivery_history_size': ReplayLimits.HASH_WINDOW_SIZE})
                self.assertEqual(mock_signal.call_args_list[-1],
                                 unittest.mock.call(signal.SIGTERM, mock_signal.return_value))

    @patch('src.common.process.time.sleep')
    @patch('src.common.process.signal.signal')
    def test_disabled_reader_waits_for_sigterm(self, mock_signal: MagicMock, mock_sleep: MagicMock) -> None:
        """Wait without opening ports when every configured input is disabled."""
        gateway = MagicMock(local_test_input=None, tx_serial=None)
        gateway.settings.serial_interfaces = [MagicMock(enabled=False)]
        mock_sleep.side_effect = lambda _: mock_signal.call_args_list[0].args[1](signal.SIGTERM, None)

        process_serial_gateway_reader(MagicMock(), gateway)

        mock_sleep.assert_called_once_with(0.1)
        gateway.run_serial_receiver.assert_not_called()
        self.assertEqual(mock_signal.call_args_list[-1],
                         unittest.mock.call(signal.SIGTERM, mock_signal.return_value))

    @patch('src.common.process.signal.signal')
    def test_receiver_failure_restores_signal_handler(self, mock_signal: MagicMock) -> None:
        """Restore the inherited signal handler even when receiver startup fails."""
        gateway = MagicMock()
        gateway.run_serial_receiver.side_effect = OSError('receiver failed')

        with self.assertRaisesRegex(OSError, 'receiver failed'):
            process_serial_gateway_reader(MagicMock(), gateway)

        self.assertEqual(mock_signal.call_args_list[-1],
                         unittest.mock.call(signal.SIGTERM, mock_signal.return_value))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Multiprocessing Setup                             │
# └───────────────────────────────────────────────────────────────────────────┘

class TestMultiprocessingSetup(unittest.TestCase):
    """Test Linux-only selection of fork worker startup."""

    @patch('src.common.process.multiprocessing.set_start_method')
    @patch('src.common.process.multiprocessing.get_all_start_methods', return_value=['spawn', 'fork'])
    @patch('src.common.process.multiprocessing.get_start_method',      return_value='spawn')
    @patch.object(sys, 'platform', 'linux')
    def test_linux_forces_fork_when_another_method_is_active(self,
                                                             _: MagicMock,
                                                             __: MagicMock,
                                                             mock_set: MagicMock
                                                             ) -> None:
        """Select fork after Python chooses a different Linux default."""
        configure_multiprocessing_start_method()
        mock_set.assert_called_once_with('fork', force=True)

    @patch('src.common.process.multiprocessing.set_start_method')
    @patch('src.common.process.multiprocessing.get_all_start_methods')
    @patch('src.common.process.multiprocessing.get_start_method')
    def test_non_linux_and_unavailable_or_active_fork_leave_setup_unchanged(self,
                                                                             mock_current   : MagicMock,
                                                                             mock_available : MagicMock,
                                                                             mock_set       : MagicMock
                                                                             ) -> None:
        """Leave unsupported platforms and an already-selected fork method alone."""
        with patch.object(sys, 'platform', 'darwin'):
            configure_multiprocessing_start_method()
        mock_available.assert_not_called()

        with patch.object(sys, 'platform', 'linux'):
            mock_available.return_value = ['spawn']
            configure_multiprocessing_start_method()
            mock_current.assert_not_called()

            mock_available.return_value = ['fork']
            mock_current.return_value = 'fork'
            configure_multiprocessing_start_method()

        mock_set.assert_not_called()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              OS Detection                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TestPlatformIsTails(unittest.TestCase):
    """Test Tails detection from the standard OS metadata file."""

    @patch('builtins.open', new_callable=mock_open, read_data=f'{OSIdentifier.TAILS}\nVERSION_ID="6"\n')
    def test_tails_identifier_is_recognized(self, mock_file: MagicMock) -> None:
        """Recognize the exact NAME field used by Tails."""
        self.assertTrue(platform_is_tails())
        mock_file.assert_called_once_with('/etc/os-release')

    @patch('builtins.open', new_callable=mock_open, read_data='NAME="Debian GNU/Linux"\n')
    def test_other_os_identifier_is_not_tails(self, mock_file: MagicMock) -> None:
        """Do not classify an unrelated distribution as Tails."""
        self.assertFalse(platform_is_tails())
        mock_file.assert_called_once_with('/etc/os-release')

    @patch('builtins.open', side_effect=FileNotFoundError)
    def test_missing_os_metadata_is_not_tails(self, mock_file: MagicMock) -> None:
        """Use the default platform behavior when the metadata file is absent."""
        self.assertFalse(platform_is_tails())
        mock_file.assert_called_once_with('/etc/os-release')
