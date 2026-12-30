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
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestSerialInterfaceNotifications(unittest.TestCase):
    """Name the failed diode, remind the user at their chosen interval, and recognize repairs."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore friends and save a short warning policy through authenticated application settings."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_REDUNDANT_DIODES': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        run_action(self.session, User.Alice, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'open_settings_dialog')
        for setting, value in (('dead_interface_packet_thld', 2),
                               ('dead_interface_notification_delay_s', 3),
                               ('autoreplay_times', 3)):
            run_action(self.session, User.Alice, 'edit_numeric_setting', setting=setting, value=value)
        run_action(self.session, User.Alice, 'edit_bool_setting', setting='require_resends', enabled=False)
        run_action(self.session, User.Alice, 'save_settings_changes')
        run_action(self.session, User.Alice, 'check_serial_notifications', method='settings')

    def test_restarting_keeps_endpoint_warning_settings_and_resets_the_relay_warning_policy(self) -> None:
        """Keep endpoint settings while allowing Relay to restart with its default warning policy."""
        self.session.restart()
        run_action(self.session, User.Alice, 'check_serial_notifications', method='restart-settings')
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'send_message', text='Chat works after saving interface warning settings')
        run_action(self.session, User.Bob, 'check_message', text='Chat works after saving interface warning settings',
                   direction=MsgDir.Incoming)

    def test_a_failed_input_diode_is_named_and_reminded_until_repaired_while_chat_keeps_working(self) -> None:
        """Count logical packets, dismiss and repeat warnings, reset after recovery, and ignore disabled lanes."""
        run_action(self.session, User.Alice, 'prepare_serial_lanes', correction=5, lanes=2)
        run_action(self.session, User.Alice, 'check_serial_notifications', method='input')
        for text in ('First message while one diode fails',
                     'Second message while one diode fails',
                     'A repaired diode carries messages again',
                     'Messages still arrive with the broken diode disabled',
                     'A disabled diode does not count as a failed delivery'):
            run_action(self.session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_a_failed_output_can_be_removed_and_replaced_while_the_backup_keeps_working(self) -> None:
        """Exercise real serial writes and live GUI warnings with another physical output still working."""
        run_action(self.session, User.Alice, 'check_serial_notifications', method='output')
        run_action(self.session, User.Alice, 'send_message', text='Chat works after the output diode is repaired')
        run_action(self.session, User.Bob, 'check_message', text='Chat works after the output diode is repaired',
                   direction=MsgDir.Incoming)

    def test_removing_an_input_diode_stops_reading_it_and_adding_it_back_restores_reception(self) -> None:
        """Apply physical device changes immediately while the other input keeps receiving."""
        run_action(self.session, User.Alice, 'check_serial_notifications', method='remove-input')
        run_action(self.session, User.Alice, 'send_message', text='Chat works after changing input diodes')
        run_action(self.session, User.Bob, 'check_message', text='Chat works after changing input diodes',
                   direction=MsgDir.Incoming)

    def test_an_already_disconnected_output_diode_warns_and_stops_reminding_after_reconnection(self) -> None:
        """Keep the backup output working when an adapter cannot be opened, then recognize its return."""
        run_action(self.session, User.Alice, 'check_serial_notifications', method='disconnected-output')
        run_action(self.session, User.Alice, 'send_message', text='Chat works after reconnecting the missing adapter')
        run_action(self.session, User.Bob, 'check_message', text='Chat works after reconnecting the missing adapter',
                   direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
