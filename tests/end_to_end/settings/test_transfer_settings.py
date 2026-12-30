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

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}
NUMERIC_SETTINGS = {'tm_static_delay': 0.5,
                    'tm_random_delay': 0.25,
                    'autoreplay_times': 3,
                    'max_decompress_size_mb': 3,
                    'max_number_of_contacts': 200,
                    'max_number_of_groups': 100,
                    'max_number_of_group_members': 400,
                    'max_number_of_profiles': 100,
                    'serial_baudrate': 38400,
                    'serial_error_correction': 8}


class TestTransferSettings(unittest.TestCase):
    """Persist limits and connection settings and exercise their actual transfer policies."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable incoming files on two independent chat pairs."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def check_saved_settings(self, side: User) -> None:
        """Compare saved editors, Receiver/Gateway owners, and Relay replay controls."""
        session = self.session
        run_action(session, side, 'open_settings_dialog')
        for setting, value in NUMERIC_SETTINGS.items():
            run_action(session, side, 'check_numeric_setting', setting=setting, value=value)
        for setting, enabled in (('log_file_masking', True), ('require_resends', True)):
            run_action(session, side, 'check_bool_setting', setting=setting, enabled=enabled)
        run_action(session, side, 'close_settings_dialog')
        for setting, value in NUMERIC_SETTINGS.items():
            owner = 'gateway' if setting.startswith('serial_') else 'receiver'
            run_action(session, side, 'check_setting_owner', which=owner, setting=setting, value=value)
        run_action(session, side, 'check_setting_owner', which='receiver', setting='log_file_masking', value=True)
        run_action(session, side, 'check_relay_transfer_settings')

    def test_change_contact_limits_and_serial_settings(self) -> None:
        """Reject invalid padding, observe replay and file limits, and retain owner values after restart."""
        session = self.session
        for side in session.sides:
            with self.subTest(installation=side, phase='normal settings'):
                run_action(session, side, 'open_settings_dialog')
                run_action(session, side, 'edit_numeric_setting', setting='max_number_of_contacts', value=110)
                run_action(session, side, 'reject_invalid_padding')
                run_action(session, side, 'close_settings_dialog')
                run_action(session, side, 'open_settings_dialog')
                for setting, value in NUMERIC_SETTINGS.items():
                    run_action(session, side, 'edit_numeric_setting', setting=setting, value=value)
                for setting in ('log_file_masking', 'require_resends'):
                    run_action(session, side, 'edit_bool_setting', setting=setting, enabled=True)
                run_action(session, side, 'save_settings_changes')
                self.check_saved_settings(side)
                run_action(session, side, 'record_replay_packets')
                text = f'{side} settings replay count three'
                run_action(session, side, 'send_message', text=text)
                run_action(session, PEERS[side], 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, side, 'check_replay_packets', value=3)

        for receiver in session.sides:
            with self.subTest(installation=receiver, phase='decompression limit'):
                sender = PEERS[receiver]
                for limit, accepted in ((1, False), (3, True)):
                    file_name = f'{sender}-settings-limit-{limit}.bin'
                    run_action(session, receiver, 'open_settings_dialog')
                    run_action(session, receiver, 'edit_numeric_setting', setting='max_decompress_size_mb', value=limit)
                    run_action(session, receiver, 'save_settings_changes')
                    run_action(session, receiver, 'check_setting_owner', which='receiver',
                               setting='max_decompress_size_mb', value=limit)
                    if not accepted:
                        run_action(session, receiver, 'watch_incoming_file')
                    run_action(session, sender, 'send_limit_file', file_name=file_name)
                    text = f'{sender} control after limit {limit} file'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                    run_action(session, receiver, 'check_limit_file', enabled=accepted, file_name=file_name)

        session.restart()
        for side in session.sides:
            self.check_saved_settings(side)
            run_action(session, side, 'select_group_contact', which=PEERS[side])
        for sender in session.sides:
            text = f'{sender} fresh message after transfer settings restart'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
