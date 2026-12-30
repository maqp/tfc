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

import unittest

from queue import Queue
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import call, patch

from src.backend.transmitter.commands.security.exit_wipe import exit_tfc, wipe
from src.common.gateway.gateway import Gateway
from src.common.statics import Delay, MonitorQueueSignal, RxCommand
from src.database.db_settings import Settings
from src.datagrams.tx_rp.command.command_security import DatagramRelayCommandExitTFC, DatagramRelayCommandWipeSystem


def queues_with_stale_packets() -> Any:
    """Return synchronous queues with two stale packets in every outbound queue."""
    queues = SimpleNamespace(message_packet    = Queue(),
                             command_packet    = Queue(),
                             tm_message_packet = Queue(),
                             tm_file_packet    = Queue(),
                             tm_command_packet = Queue(),
                             relay_packet      = Queue(),
                             to_monitor_proxy  = Queue())
    for packet_queue in (queues.message_packet, queues.command_packet,
                         queues.tm_message_packet, queues.tm_file_packet,
                         queues.tm_command_packet, queues.relay_packet):
        packet_queue.put(b'first')
        packet_queue.put(b'second')
    return queues


class TestExitAndWipe(unittest.TestCase):
    """Test ordered shutdown commands, queue draining, and local-test delays."""

    def test_exit_drops_stale_packets_and_queues_exact_shutdown_signals(self) -> None:
        """Place Receiver and Relay exit commands ahead of the local monitor signal."""
        queues   = queues_with_stale_packets()
        settings = SimpleNamespace(traffic_masking    = True,
                                   local_testing_mode = False)
        gateway  = SimpleNamespace(settings=SimpleNamespace(data_diode_sockets=1))

        with patch('src.backend.transmitter.commands.security.exit_wipe.queue_command') as queue_receiver, \
                patch('src.backend.transmitter.commands.security.exit_wipe.queue_relay_datagram') as queue_relay, \
                patch('src.backend.transmitter.commands.security.exit_wipe.race_condition_delay') as delay:
            exit_tfc(cast(Settings, cast(object, settings)), queues, cast(Gateway, cast(object, gateway)))

        for packet_queue in (queues.message_packet, queues.command_packet,
                             queues.tm_message_packet, queues.tm_file_packet,
                             queues.tm_command_packet, queues.relay_packet):
            self.assertTrue(packet_queue.empty())
        command = queue_receiver.call_args.args[2]
        self.assertEqual(command.raw_bytes, bytes(RxCommand.EXIT_PROGRAM))
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramRelayCommandExitTFC)
        self.assertIs(queues.to_monitor_proxy.get_nowait(), MonitorQueueSignal.EXIT)
        delay.assert_not_called()

    def test_exit_uses_network_or_local_test_delay_when_unmasked(self) -> None:
        """Use the gateway delay in production and deterministic socket delays locally."""
        for local_testing in (False, True):
            queues   = queues_with_stale_packets()
            settings = SimpleNamespace(traffic_masking=False, local_testing_mode=local_testing)
            gateway  = SimpleNamespace(settings=SimpleNamespace(data_diode_sockets=2))
            with self.subTest(local_testing=local_testing), \
                    patch('src.backend.transmitter.commands.security.exit_wipe.queue_command'), \
                    patch('src.backend.transmitter.commands.security.exit_wipe.queue_relay_datagram'), \
                    patch('src.backend.transmitter.commands.security.exit_wipe.race_condition_delay') as delay, \
                    patch('src.backend.transmitter.commands.security.exit_wipe.time.sleep') as sleep:
                exit_tfc(cast(Settings, cast(object, settings)), queues, cast(Gateway, cast(object, gateway)))

            if local_testing:
                self.assertEqual(sleep.call_args_list,
                                 [call(Delay.LOCAL_TESTING_PACKET_DELAY.value), call(3.0)])
                delay.assert_not_called()
            else:
                delay.assert_called_once_with(gateway)
                sleep.assert_not_called()

    def test_wipe_queues_exact_wipe_signals(self) -> None:
        """Queue the ordered cross-computer wipe signals."""
        queues   = queues_with_stale_packets()
        settings = SimpleNamespace(traffic_masking=True, local_testing_mode=False)
        gateway  = SimpleNamespace(settings=SimpleNamespace(data_diode_sockets=1))

        with patch('src.backend.transmitter.commands.security.exit_wipe.queue_command') as queue_receiver, \
                patch('src.backend.transmitter.commands.security.exit_wipe.queue_relay_datagram') as queue_relay:
            wipe(cast(Settings, cast(object, settings)), queues, cast(Gateway, cast(object, gateway)), confirm=False)

        command = queue_receiver.call_args.args[2]
        self.assertEqual(command.raw_bytes, bytes(RxCommand.WIPE_SYSTEM))
        self.assertIsInstance(queue_relay.call_args.args[1], DatagramRelayCommandWipeSystem)
        self.assertIs(queues.to_monitor_proxy.get_nowait(), MonitorQueueSignal.WIPE)

    def test_wipe_uses_network_or_local_test_delay_when_unmasked(self) -> None:
        """Apply the production race delay or both configured local-test sleeps."""
        for local_testing in (False, True):
            queues   = queues_with_stale_packets()
            settings = SimpleNamespace(traffic_masking=False, local_testing_mode=local_testing)
            gateway  = SimpleNamespace(settings=SimpleNamespace(data_diode_sockets=2))
            with self.subTest(local_testing=local_testing), \
                    patch('src.backend.transmitter.commands.security.exit_wipe.queue_command'), \
                    patch('src.backend.transmitter.commands.security.exit_wipe.queue_relay_datagram'), \
                    patch('src.backend.transmitter.commands.security.exit_wipe.race_condition_delay') as delay, \
                    patch('src.backend.transmitter.commands.security.exit_wipe.time.sleep') as sleep:
                wipe(cast(Settings, cast(object, settings)), queues, cast(Gateway, cast(object, gateway)))

            if local_testing:
                self.assertEqual(sleep.call_args_list, [call(0.8), call(4.4)])
                delay.assert_not_called()
            else:
                delay.assert_called_once_with(gateway)
                sleep.assert_not_called()


if __name__ == '__main__':
    unittest.main()
