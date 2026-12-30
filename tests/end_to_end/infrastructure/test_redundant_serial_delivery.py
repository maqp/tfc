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

from src.common.statics import ProgramID
from src.common.utils.io_replay import OUTGOING_DIR_NAME, PACKET_FILE_SUFFIX
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestRedundantSerialDelivery(unittest.TestCase):
    """Keep user messages, commands, and files correct when parallel or repeated wire copies are damaged."""

    session: FunctionalitySession
    correction: int

    def setUp(self) -> None:
        """Restore two friends using independent, configurable diode sockets and enable real incoming attachments."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_REDUNDANT_DIODES': '1'}))
        self.session    = load_test_users(self, sides=(User.Alice, User.Bob))
        self.correction = 5
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def prepare_transport(self,
                          correction : int,
                          lanes      : int,
                          ) -> None:
        """Save the user's global codec/replay choices, restart every program, and open the chosen parallel lanes."""
        self.correction = correction

        session = self.session
        for side in session.sides:
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_numeric_setting', setting='serial_error_correction', value=correction)
            run_action(session, side, 'edit_numeric_setting', setting='autoreplay_times', value=3)
            run_action(session, side, 'edit_bool_setting', setting='require_resends', enabled=False)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'check_setting_owner', which='gateway', setting='serial_error_correction', value=correction)
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'prepare_serial_lanes', correction=correction, lanes=lanes)

    def exercise_damaged_transport(self, scenario: str) -> None:
        """Check normal commands, adjacent chat messages, and exact attachments in both directions under wire faults."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'set_serial_faults', method=scenario)
        prefixes: list[str] = []
        files: list[tuple[User, str]] = []
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            nickname = f'{receiver.title()}{scenario.replace("-", "")}{self.correction}'
            run_action(session, sender, 'change_nick_command', nick=nickname)
            prefix = f'{sender} ordered messages with {scenario} with correction {self.correction} in {self._testMethodName}'
            prefixes.append(prefix)
            run_action(session, sender, 'queue_serial_messages', text=prefix)
            for side in session.sides:
                run_action(session, side, 'check_serial_messages', text=prefix)
            name = f'{sender}-{scenario}-{self.correction}-{self._testMethodName}.bin'
            run_action(session, receiver, 'watch_incoming_file')
            run_action(session, sender, 'send_file', file_name=name)
            run_action(session, receiver, 'check_file', file_name=name)
            files.append((receiver, name))
        for prefix in prefixes:
            for side in session.sides:
                run_action(session, side, 'check_serial_messages', text=prefix)
        for receiver, name in files:
            run_action(session, receiver, 'check_file', file_name=name)
        for side in session.sides:
            run_action(session, side, 'check_serial_faults', method=scenario)
            run_action(session, side, 'clear_serial_faults')

    def test_one_good_serial_lane_delivers_commands_messages_and_files_once_when_other_lanes_fail(self) -> None:
        """Deliver once in order using a good lane while the other lanes corrupt or drop packets."""
        self.prepare_transport(5, 3)
        self.exercise_damaged_transport('one-good')

    def test_majority_recovers_messages_and_files_when_every_parallel_copy_is_individually_invalid(self) -> None:
        """Corrupt disjoint ranges beyond RS repair and reconstruct validated messages and files."""
        self.prepare_transport(5, 3)
        self.exercise_damaged_transport('independent')

    def test_automatic_repeats_recover_commands_messages_and_files_on_a_single_damaged_lane(self) -> None:
        """Recover from three individually undecodable automatic repeats on one lane."""
        self.prepare_transport(5, 1)
        self.exercise_damaged_transport('repeats')

    def test_reed_solomon_repairs_a_single_good_lane_with_errors_inside_its_correction_limit(self) -> None:
        """Recover five changed bytes while the other two lanes drop every packet."""
        self.prepare_transport(5, 3)
        self.exercise_damaged_transport('correctable')

    def test_a_serial_lane_reconnects_without_duplicating_or_reordering_adjacent_messages(self) -> None:
        """Drop an established receive connection, retain the other lanes, and deliver fresh traffic after reconnect."""
        self.prepare_transport(5, 3)
        for side in self.session.sides:
            run_action(self.session, side, 'reconnect_serial_lane')
        self.exercise_damaged_transport('one-good')

    def test_unrecoverable_corruption_and_tied_copy_lengths_never_publish_unvalidated_plaintext(self) -> None:
        """Reject bad copies without partial attachments, then resume normal encrypted traffic on the same contacts."""
        self.prepare_transport(5, 3)
        self.reject_unrecoverable_copies()

    def reject_unrecoverable_copies(self) -> None:
        """Keep corrupt messages, commands, and attachments out of Receiver, including tied copy lengths."""
        for scenario in ('common', 'tie'):
            for side in self.session.sides:
                run_action(self.session, side, 'capture_serial_plaintext')
                run_action(self.session, side, 'set_serial_faults', method=scenario)
            run_action(self.session, User.Alice, 'queue_unrecoverable_message', text=f'Never publish {scenario}')
            run_action(self.session, User.Alice, 'queue_unrecoverable_command', text=f'Undelivered{scenario}Name')
            name = f'rejected-{scenario}-{self.correction}.bin'
            run_action(self.session, User.Alice, 'send_file', file_name=name)
            for side in self.session.sides:
                run_action(self.session, side, 'check_no_corrupt_plaintext')
                run_action(self.session, side, 'check_serial_faults', method=scenario)
                run_action(self.session, side, 'clear_serial_faults')
            prefix = f'Good follow-up after {scenario} with correction {self.correction}'
            run_action(self.session, User.Alice, 'queue_serial_messages', text=prefix)
            for side in self.session.sides:
                run_action(self.session, side, 'check_serial_messages', text=prefix)


class TestAutomaticReplayDelivery(unittest.TestCase):
    """Recover a lost chat copy without persisting a Relay resend buffer."""

    def test_automatic_replay_delivers_my_message_once_when_the_first_receiver_copy_is_lost(self) -> None:
        """Send with three copies, observe a quiet link afterward, and reopen without a Relay resend buffer."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_REDUNDANT_DIODES': '1'}))
        session = self.enterContext(FunctionalitySession(group=True, settings=True))
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_numeric_setting', setting='autoreplay_times', value=3)
        run_action(session, User.Alice, 'save_settings_changes')
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')

        text = 'One message after losing the first Receiver copy'
        run_action(session, User.Alice, 'send_with_first_receiver_copy_dropped', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

        relay_buffer = session.working_dirs[User.Alice] / OUTGOING_DIR_NAME / ProgramID.RP
        self.assertTrue(relay_buffer.is_dir())
        self.assertEqual(list(relay_buffer.glob(f'*{PACKET_FILE_SUFFIX}')), [])
        session.restart()
        self.assertEqual(list(relay_buffer.glob(f'*{PACKET_FILE_SUFFIX}')), [])

        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'check_numeric_setting', setting='autoreplay_times', value=3)
        run_action(session, User.Alice, 'check_automatic_replay_settings')
        run_action(session, User.Alice, 'close_settings_dialog')


if __name__ == '__main__':
    unittest.main()
