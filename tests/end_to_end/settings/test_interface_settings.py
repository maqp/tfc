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


PEERS      = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}
COLORS     = ('#dd55aa', '#36b6e8', '#e0b43d', '#9f78ed')
VISIBILITY = (('profile_address', 'nowhere'),
              ('contact_address', 'conversation_window'),
              ('group_id', 'contact_list'),
              ('double_space', 'nothing'))


class TestInterfaceSettings(unittest.TestCase):
    """Persist identifier visibility and chat colors independently on four installations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, save direct controls, and create a four-person group."""
        self.session = load_test_users(self)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        for sender in session.sides:
            text = f'{sender} saved interface color control'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

    def test_show_and_hide_identifiers_and_change_chat_colors(self) -> None:
        """Discard previews, authenticate display changes, and retain colors and scopes through restart."""
        session = self.session
        for side, color in zip(session.sides, COLORS, strict=True):
            with self.subTest(installation=side):
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                run_action(session, side, 'check_interface_visibility', value='default')
                run_action(session, side, 'check_message_contrast', value=87)
                run_action(session, side, 'check_accent_samples', value='#15ad99')
                for saved in (False, True):
                    run_action(session, side, 'open_settings_dialog')
                    for setting, value in VISIBILITY:
                        run_action(session, side, 'edit_interface_choice', setting=setting, value=value)
                    run_action(session, side, 'edit_message_contrast', value=100)
                    run_action(session, side, 'edit_interface_accent', value=color)
                    close = 'close_settings_dialog' if side in (User.Alice, User.Chuck) else 'escape_settings_dialog'
                    run_action(session, side, 'save_interface_settings' if saved else close)
                    run_action(session, side, 'check_interface_visibility', value='configured' if saved else 'default')
                    run_action(session, side, 'check_message_contrast', value=100 if saved else 87)
                    run_action(session, side, 'check_accent_samples', value=color if saved else '#15ad99')
                run_action(session, side, 'check_double_space_noop')

        session.restart()
        for side, color in zip(session.sides, COLORS, strict=True):
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'check_interface_visibility', value='configured')
            run_action(session, side, 'check_message_contrast', value=100)
            run_action(session, side, 'check_accent_samples', value=color)
            run_action(session, side, 'check_setting_owner', which='receiver', setting='message_text_contrast', value=100)
            run_action(session, side, 'check_double_space_noop')
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            run_action(session, side, 'load_history', method='command', keep=f'{side} saved interface color control')
            run_action(session, side, 'check_message_contrast', value=100)
            run_action(session, side, 'select_group')
            run_action(session, side, 'check_message_contrast', value=100)
            run_action(session, side, 'select_group_contact', which=PEERS[side])
        for sender in session.sides:
            text = f'{sender} fresh message after interface settings restart'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
