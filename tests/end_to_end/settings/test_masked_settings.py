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
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


NORMAL_ORDER = ['peer', User.Chuck, User.David, 'friends']


class TestMaskedSettings(unittest.TestCase):
    """Reject connection edits and real conversation drops while traffic masking remains active."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends under the Qt platform used by native drag tests and create Friends."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.David), (User.David, User.Chuck)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_disable_connection_settings_and_chat_reordering_during_traffic_masking(self) -> None:
        """Keep disabled editors and saved order fixed while allowed settings and confirmed files still work."""
        session = self.session
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(sender=sender):
                run_action(session, sender, 'open_settings_dialog')
                for setting, value in (('tm_static_delay', 0.5), ('tm_random_delay', 0.25)):
                    run_action(session, sender, 'edit_numeric_setting', setting=setting, value=value)
                run_action(session, sender, 'save_settings_changes')
                run_action(session, sender, 'check_navigation_order', setting='conversations',
                           order=NORMAL_ORDER, normal=NORMAL_ORDER, pinned=[])
                run_action(session, sender, 'select_group_contact', which=receiver)
                run_action(session, sender, 'set_traffic_masking', enabled=True)
                run_action(session, sender, 'check_settings_masking_state', enabled=True)
                run_action(session, sender, 'open_settings_dialog')
                run_action(session, sender, 'check_masked_settings_controls')
                run_action(session, sender, 'edit_message_contrast', value=100)
                for setting in ('auth_contact_nickname', 'confirm_tm_files'):
                    run_action(session, sender, 'edit_bool_setting', setting=setting, enabled=False)
                run_action(session, sender, 'save_settings_changes')
                run_action(session, sender, 'check_message_contrast', value=100)
                run_action(session, sender, 'open_settings_dialog')
                for setting in ('auth_contact_nickname', 'confirm_tm_files'):
                    run_action(session, sender, 'check_bool_setting', setting=setting, enabled=False)
                run_action(session, sender, 'close_settings_dialog')
                run_action(session, sender, 'reject_masked_navigation_drag', setting='conversations',
                           which='peer', method=User.Chuck, count=1, order=NORMAL_ORDER, normal=NORMAL_ORDER, pinned=[])
                run_action(session, sender, 'select_group_contact', which=receiver)
                run_action(session, receiver, 'select_group_contact', which=sender)

                direct = f'{sender}-settings-masked-direct.bin'
                run_action(session, sender, 'send_file', file_name=direct)
                run_action(session, sender, 'check_masked_file_bypass')
                run_action(session, receiver, 'check_masked_file_received', file_name=direct)
                run_action(session, sender, 'open_settings_dialog')
                run_action(session, sender, 'edit_message_contrast', value=87)
                for setting in ('auth_contact_nickname', 'confirm_tm_files'):
                    run_action(session, sender, 'edit_bool_setting', setting=setting, enabled=True)
                run_action(session, sender, 'save_settings_changes')
                run_action(session, sender, 'check_message_contrast', value=87)
                canceled  = f'{sender}-settings-masked-canceled.bin'
                confirmed = f'{sender}-settings-masked-confirmed.bin'
                for enabled, file_name in ((False, canceled), (True, confirmed)):
                    run_action(session, sender, 'open_settings_file_confirmation', file_name=file_name)
                    run_action(session, sender, 'act_settings_file_confirmation', enabled=enabled, file_name=file_name)
                run_action(session, receiver, 'check_masked_file_received', file_name=confirmed)
                for side in session.sides:
                    run_action(session, side, 'check_file_cancelled', file_name=canceled)
                run_action(session, sender, 'set_traffic_masking', enabled=False)
                run_action(session, sender, 'check_settings_masking_state', enabled=False)
                run_action(session, sender, 'open_settings_dialog')
                for setting in ('tm_static_delay', 'tm_random_delay'):
                    run_action(session, sender, 'edit_numeric_setting', setting=setting, value=2.0)
                run_action(session, sender, 'save_settings_changes')

                changed = ['friends', 'peer', User.Chuck, User.David]
                run_action(session, sender, 'drag_navigation_row', setting='conversations', which='friends',
                           method='peer', count=0, order=changed, normal=changed, pinned=[])
                run_action(session, sender, 'drag_navigation_row', setting='conversations', which='friends',
                           method=User.David, count=3, order=NORMAL_ORDER, normal=NORMAL_ORDER, pinned=[])
                run_action(session, sender, 'select_group_contact', which=receiver)
                text = f'{sender} fresh direct probe after masked settings'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

        session.restart()
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_settings_masking_state', enabled=False)
            run_action(session, side, 'check_navigation_order', setting='conversations',
                       order=NORMAL_ORDER, normal=NORMAL_ORDER, pinned=[])


if __name__ == '__main__':
    unittest.main()
