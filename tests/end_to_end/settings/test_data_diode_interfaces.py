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
from tests.end_to_end.settings.data_diode_steps import INVALID_INTERFACE_RECORDS


PROGRAMS = ('transmitter', 'relay', 'receiver')


class TestDataDiodeInterfaces(unittest.TestCase):
    """Configure all three programs and keep their chosen interfaces tied to actual delivery."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends using real independently configurable simulated data-diode routes."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_DATA_DIODES': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)

    def configure_each_program(self, scenario: str, *, text: str = '') -> None:
        """Perform the same user-visible configuration scenario on Source, Networked, and Destination."""
        for program in PROGRAMS:
            with self.subTest(program=program):
                run_action(self.session, User.Alice, 'configure_diodes', which=program, method=scenario, text=text)

    def exchange_messages(self, phase: str) -> None:
        """Require fresh encrypted messages to cross the configured endpoint stacks in both directions."""
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can chat {phase} in {self._testMethodName}'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_add_name_disable_and_remove_simulated_interfaces_then_chat_over_the_remaining_lane(self) -> None:
        """Retain unsaved drafts, cancel and confirm removals, and apply lanes without overwriting production JSON."""
        self.configure_each_program('local')
        self.exchange_messages('using the remaining backup diode')
        self.session.restart()
        self.configure_each_program('local-restart')
        self.exchange_messages('after restoring default local-test lanes on restart')

    def test_saved_serial_interfaces_drive_only_enabled_devices_and_survive_restart_while_disconnected(self) -> None:
        """Send or receive real serial bytes through saved terminal devices and retain all choices after restart."""
        self.configure_each_program('production')
        self.session.restart()
        self.configure_each_program('restart')
        self.exchange_messages('after saving and reloading physical-interface settings')

    def test_relative_and_duplicate_device_paths_are_rejected_even_for_aliases_and_disabled_interfaces(self) -> None:
        """Reject the whole invalid configuration while allowing an absolute path for an unplugged adapter."""
        self.configure_each_program('validation')
        self.exchange_messages('after rejecting duplicate serial adapters')

    def test_reopening_with_invalid_data_diode_settings_warns_me_and_i_can_restore_chat(self) -> None:
        """Reset invalid interface records at startup, then save matching settings and deliver again."""
        for record in INVALID_INTERFACE_RECORDS:
            with self.subTest(record=record):
                self.configure_each_program('damage-serial-settings', text=record)
                self.session.restart()
                self.configure_each_program('check-reset')

        self.configure_each_program('save-recovery')
        self.session.restart()
        self.configure_each_program('check-recovery')
        self.exchange_messages('after recovering Data Diode Configuration')

    def test_return_keeps_the_draft_and_failed_save_preserves_the_old_settings_until_retry(self) -> None:
        """Avoid false success and partial writes, keep the draft, and save it successfully on retry."""
        self.configure_each_program('drafts')
        self.exchange_messages('after recovering a failed serial-settings save')

    def test_select_a_detected_adapter_and_keep_its_path_after_cancelled_refresh_and_disconnection(self) -> None:
        """List detected USB adapters, retain selection after canceled UART authentication, and keep unplugged paths."""
        self.configure_each_program('detected')
        self.exchange_messages('after a selected serial device disconnects')


if __name__ == '__main__':
    unittest.main()
