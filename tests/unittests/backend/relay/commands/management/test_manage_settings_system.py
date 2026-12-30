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
from unittest.mock import MagicMock

from src.backend.relay.commands.management.manage_settings_system import (
    change_autoreplay_times,
    change_baudrate,
    change_contact_requests,
    change_ec_ratio,
    change_interface_notification,
    change_require_resends,
    change_runtime_settings,
    queue_relay_status_message,
)
from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.queues import RelayQueue
from src.common.statics import TFCSettingKey
from src.common.types_custom import BoolRequireResends, IntAutoreplayTimes, IntSerialBaudrate, IntSerialErrorCorrection
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


# noinspection PyTypeChecker
class TestManageSettingsSystem(unittest.TestCase):
    """Test saving Relay settings, notifying workers, and reporting the result."""

    def setUp(self) -> None:
        """Create synchronous queues and inspectable setting collaborators."""
        self.queues   = relay_queues()
        self.settings = SimpleNamespace(serial_error_correction = None,
                                        serial_baudrate         = None,
                                        set_require_resends     = MagicMock(),
                                        store_settings          = MagicMock())
        self.gateway  = SimpleNamespace(settings=self.settings)

    def test_status_message_reaches_terminal_bundle_and_gui(self) -> None:
        """Publish identical status text through both Relay presentation channels."""
        with mock.patch('src.backend.relay.commands.management.manage_settings_system.queue_relay_gui_status') \
                as queue_status:
            queue_relay_status_message(self.queues, 'Changed.')

        self.assertEqual(self.queues.relay_status_messages.get_nowait(), 'Changed.')
        queue_status.assert_called_once_with(self.queues, 'Changed.')

    def test_interface_warning_settings_change_only_the_selected_shared_value(self) -> None:
        """Apply delay and packet threshold independently without persisting them."""
        self.gateway.dead_interface_notification_delay_s = SimpleNamespace(value=30)
        self.gateway.dead_interface_packet_thld          = SimpleNamespace(value=10)

        gateway = cast(Gateway, cast(object, self.gateway))
        change_interface_notification(gateway, DatagramRelayChangeSetting(
            TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, b'60'))
        self.assertEqual(self.gateway.dead_interface_notification_delay_s.value, 60)
        self.assertEqual(self.gateway.dead_interface_packet_thld.value, 10)

        change_interface_notification(gateway, DatagramRelayChangeSetting(
            TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, b'20'))
        self.assertEqual(self.gateway.dead_interface_notification_delay_s.value, 60)
        self.assertEqual(self.gateway.dead_interface_packet_thld.value, 20)
        self.settings.store_settings.assert_not_called()

    def test_error_correction_and_baudrate_persist_restart_settings(self) -> None:
        """Store typed serial settings and report that restart is required."""
        cases = [(change_ec_ratio, 'integer_value', 37,      'serial_error_correction', IntSerialErrorCorrection(37), 'Error correction ratio will change on restart.'),
                 (change_baudrate, 'integer_value', 115_200, 'serial_baudrate',         IntSerialBaudrate(115_200),   'Baud rate will change on restart.')]

        for function, field, value, setting_name, expected, message in cases:
            with self.subTest(function=function.__name__):
                queues   = relay_queues()
                datagram = SimpleNamespace(**{field: value})
                function(self.gateway, queues, datagram)

                self.assertEqual(getattr(self.settings, setting_name), expected)
                self.assertEqual(queues.relay_status_messages.get_nowait(), message)

        self.assertEqual(self.settings.store_settings.call_count, 2)

    def test_contact_request_setting_reports_and_queues_both_states(self) -> None:
        """Forward enabled and disabled request policy exactly to its manager."""
        for enabled, state in ((True, 'enabled'), (False, 'disabled')):
            with self.subTest(enabled=enabled):
                queues = relay_queues()
                change_contact_requests(queues, SimpleNamespace(boolean_value=enabled))

                self.assertIs(queues.from_rec_to_crm_accept_requests_setting.get_nowait(), enabled)
                self.assertEqual(queues.relay_status_messages.get_nowait(),
                                 f'Contact requests have been {state}.')

    def test_require_resends_updates_dispatcher_and_destination(self) -> None:
        """Send the resend setting to both packet-processing workers."""
        for enabled, state in ((True, 'enabled'), (False, 'disabled')):
            with self.subTest(enabled=enabled):
                queues = relay_queues()
                change_require_resends(self.gateway, queues, SimpleNamespace(boolean_value=enabled))
                expected = (TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(enabled))

                self.assertEqual(queues.from_gwr_to_rpe_relay_runtime_settings.get_nowait(), expected)
                self.assertEqual(queues.relay_runtime_settings_to_dst.get_nowait(), expected)
                self.assertEqual(queues.relay_status_messages.get_nowait(),
                                 f'Resend tracking has been {state}.')
        self.assertEqual(self.settings.set_require_resends.call_args_list, [mock.call(True), mock.call(False)])

    def test_require_resends_save_failure_leaves_the_running_policy_unchanged(self) -> None:
        """Report a storage failure before publishing a resend-policy change."""
        self.settings.set_require_resends.side_effect = OSError('disk error')
        with self.assertRaisesRegex(SoftError, 'Could not save Require resends'):
            change_require_resends(self.gateway, self.queues, SimpleNamespace(boolean_value=True))

        self.assertTrue(self.queues.from_gwr_to_rpe_relay_runtime_settings.empty())
        self.assertTrue(self.queues.relay_status_messages.empty())

    def test_autoreplay_count_updates_destination(self) -> None:
        """Forward the typed replay count and its exact user-facing value."""
        change_autoreplay_times(self.queues, SimpleNamespace(integer_value=4))

        self.assertEqual(self.queues.relay_runtime_settings_to_dst.get_nowait(),
                         (TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(4)))
        self.assertEqual(self.queues.relay_status_messages.get_nowait(),
                         'Relay autoreplay count set to 4.')

    def test_runtime_snapshot_is_applied_atomically_in_exact_queue_order(self) -> None:
        """Publish all three bootstrap values to their respective consumers."""
        datagram = SimpleNamespace(allow_contact_requests = False,
                                   require_resends        = True,
                                   autoreplay_times       = 7)

        change_runtime_settings(self.gateway, self.queues, datagram)
        self.settings.set_require_resends.assert_called_once_with(True)

        self.assertFalse(self.queues.from_rec_to_crm_accept_requests_setting.get_nowait())
        self.assertEqual(self.queues.from_gwr_to_rpe_relay_runtime_settings.get_nowait(),
                         (TFCSettingKey.REQUIRE_RESENDS, BoolRequireResends(True)))
        self.assertTrue(self.queues.from_gwr_to_rpe_relay_runtime_settings.empty())
        self.assertEqual([self.queues.relay_runtime_settings_to_dst.get_nowait() for _ in range(2)],
                         [(TFCSettingKey.REQUIRE_RESENDS,  BoolRequireResends(True)),
                          (TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(7))])
        self.assertEqual([self.queues.relay_status_messages.get_nowait() for _ in range(3)],
                         ['Contact requests have been disabled.',
                          'Resend tracking has been enabled.',
                          'Relay autoreplay count set to 7.'])

    def test_runtime_snapshot_reports_all_enabled_states(self) -> None:
        """Render enabled wording for every boolean in a bootstrap snapshot."""
        datagram = SimpleNamespace(allow_contact_requests = True,
                                   require_resends        = True,
                                   autoreplay_times       = 1)

        change_runtime_settings(self.gateway, self.queues, datagram)

        messages = [self.queues.relay_status_messages.get_nowait() for _ in range(3)]
        self.assertEqual(messages[0], 'Contact requests have been enabled.')
        self.assertEqual(messages[1], 'Resend tracking has been enabled.')
        self.assertEqual(messages[2], 'Relay autoreplay count set to 1.')
