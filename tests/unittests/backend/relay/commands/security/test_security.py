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

import queue
import unittest

from types import SimpleNamespace
from typing import cast
from unittest import mock

from src.backend.relay.commands.security.security import (
    clear_ciphertext_cache,
    clear_packet_tracking_history,
    exit_tfc,
    race_condition_delay,
    wipe,
)
from src.common.gateway.gateway import Gateway
from src.common.queues import RelayQueue
from src.common.statics import Delay, MonitorQueueSignal, ProgramID


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def gateway(local_testing_mode: bool, data_diode_sockets: bool = False) -> Gateway:
    """Return the typed gateway surface consumed by Relay security commands."""
    settings = SimpleNamespace(local_testing_mode = local_testing_mode,
                               data_diode_sockets = data_diode_sockets,
                               program_id         = ProgramID.RP)
    return cast(Gateway, cast(object, SimpleNamespace(settings=settings)))


class TestRaceConditionDelay(unittest.TestCase):
    """Test deterministic local-testing delays around security commands."""

    def test_production_mode_has_no_artificial_delay(self) -> None:
        """Avoid sleeping when physical gateway timing owns command ordering."""
        with mock.patch('src.backend.relay.commands.security.security.time.sleep') as sleep:
            race_condition_delay(gateway(False))

        sleep.assert_not_called()

    def test_local_testing_waits_for_packet_and_optional_socket_delivery(self) -> None:
        """Wait for simulated serial and data-diode delivery in exact order."""
        with mock.patch('src.backend.relay.commands.security.security.time.sleep') as sleep:
            race_condition_delay(gateway(True, True))

        self.assertEqual(sleep.call_args_list,
                         [mock.call(Delay.LOCAL_TESTING_PACKET_DELAY), mock.call(1.0)])


class TestSecurityCommands(unittest.TestCase):
    """Test shutdown, wipe, display, and local replay cleanup effects."""

    def setUp(self) -> None:
        """Create a production-mode gateway and synchronous Relay queues."""
        self.gateway = gateway(False)
        self.queues  = relay_queues()

    def test_exit_waits_before_signalling_onion_service(self) -> None:
        """Preserve command-delivery ordering before requesting process exit."""
        with mock.patch('src.backend.relay.commands.security.security.race_condition_delay') as delay:
            exit_tfc(self.gateway, self.queues)

        delay.assert_called_once_with(self.gateway)
        self.assertIs(self.queues.close_onion_service_signal.get_nowait(), MonitorQueueSignal.EXIT)

    def test_wipe_waits_then_signals(self) -> None:
        """Preserve command-delivery ordering before requesting system teardown."""
        effects: list[str] = []
        original_put = self.queues.close_onion_service_signal.put

        def record_signal(signal: MonitorQueueSignal) -> None:
            """Record the queue effect before delegating to the real queue."""
            effects.append('signal')
            original_put(signal)

        with mock.patch('src.backend.relay.commands.security.security.race_condition_delay', side_effect=lambda _gateway: effects.append('delay')):
            with mock.patch.object(self.queues.close_onion_service_signal, 'put', side_effect=record_signal):
                wipe(self.gateway, self.queues)

        self.assertEqual(effects, ['delay', 'signal'])
        self.assertIs(self.queues.close_onion_service_signal.get_nowait(), MonitorQueueSignal.WIPE)

    def test_clear_ciphertext_cache_removes_both_directions_and_reports_count(self) -> None:
        """Clear send and receive replay data before notifying consumers and GUI."""
        cases = [(0, 0, 'Cleared 0 cached replay entries on Relay.'),
                 (1, 0, 'Cleared 1 cached replay entry on Relay.'),
                 (1, 2, 'Cleared 3 cached replay entries on Relay.')]
        for sent, received, message in cases:
            with self.subTest(sent=sent, received=received):
                queues = relay_queues()
                with mock.patch('src.backend.relay.commands.security.security.clear_cached_send_data',    return_value=sent)     as clear_send, \
                     mock.patch('src.backend.relay.commands.security.security.clear_cached_receive_data', return_value=received) as clear_receive, \
                     mock.patch('src.backend.relay.commands.security.security.queue_relay_gui_log') as gui_log:
                    clear_ciphertext_cache(self.gateway, queues)

                clear_send.assert_called_once_with(ProgramID.RP)
                clear_receive.assert_called_once_with(ProgramID.RP, clear_files=True)
                self.assertTrue(queues.replay_cache_clear.get_nowait())
                gui_log.assert_called_once_with(queues, message)

    def test_clear_packet_history_queues_request_for_outgoing_worker(self) -> None:
        """Ask the outgoing worker to clear after forwarding Receiver commands."""
        clear_packet_tracking_history(self.queues)
        self.assertIs(self.queues.packet_tracking_history_clear_requests.get_nowait(), True)
        self.assertTrue(self.queues.packet_tracking_history_clear.empty())
