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
from tests.end_to_end.common.profile_migration import create_replacement_migration_group
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupOrderTrafficMasking(unittest.TestCase):
    """Refuse group pin transitions and native drops while retaining the traffic-masking destination."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore migrated friends and two independent groups using Qt's native drag platform."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_QT_PLATFORM': 'minimal'}))
        self.session = load_test_users(self)

        session = self.session
        create_replacement_migration_group(session)
        run_action(session, User.Alice, 'create_control_group', which=User.Bob)
        run_action(session, User.Bob, 'select_migration_contact', which=User.Alice, profile='new')
        run_action(session, User.Bob, 'join_expanded_group', which='control', name='Side Room', members=[User.Alice],
                   member_profiles={User.Alice: 'migrated'})
        run_action(session, User.Alice, 'open_settings_dialog')
        for setting, value in (('tm_static_delay', 0.5), ('tm_random_delay', 0.25)):
            run_action(session, User.Alice, 'edit_numeric_setting', setting=setting, value=value)
        run_action(session, User.Alice, 'save_settings_changes')

    def test_prevent_group_pinning_and_reordering_during_traffic_masking(self) -> None:
        """Reject pin/unpin and drops in both sections, deliver masked traffic, then recover the allowed controls."""
        session = self.session
        normal  = ['peer', User.David, 'friends', 'control']
        order   = ['friends', 'peer', User.David, 'control']
        for target, pins in (('friends', ['friends']), ('peer', ['friends', 'peer'])):
            run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                       which=target, enabled=True, order=order, normal=normal, pinned=pins)
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='new')
        run_action(session, User.Alice, 'prepare_search_navigation', keep='Masked order draft café 東京 🙂')
        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        for target in ('friends', 'control', 'peer', User.David):
            with self.subTest(disabled_pin_transition=target):
                run_action(session, User.Alice, 'check_masked_navigation_pin', setting='conversations', profile='migrated',
                           which=target, order=order, normal=normal, pinned=['friends', 'peer'])
        for target, neighbor, index in (('friends', 'peer', 1), ('control', User.David, 0)):
            with self.subTest(rejected_group_drag=target):
                run_action(session, User.Alice, 'reject_masked_navigation_drag', setting='conversations', profile='migrated',
                           which=target, method=neighbor, count=index, order=order, normal=normal,
                           pinned=['friends', 'peer'])
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='new')
        run_action(session, User.Bob, 'select_migration_contact', which=User.Alice, profile='new')
        text = 'Masked direct route remains usable after rejected group order changes'
        run_action(session, User.Alice, 'send_after_abandoned_edit', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=False)
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='control', enabled=True, order=['friends', 'peer', 'control', User.David],
                   normal=normal, pinned=['friends', 'peer', 'control'])
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which='control', method='friends', count=0, order=['control', 'friends', 'peer', User.David],
                   normal=normal, pinned=['control', 'friends', 'peer'])
        run_action(session, User.Alice, 'pin_navigation_row', setting='conversations', profile='migrated',
                   which='friends', enabled=False, order=['control', 'peer', User.David, 'friends'],
                   normal=normal, pinned=['control', 'peer'])
        run_action(session, User.Alice, 'drag_navigation_row', setting='conversations', profile='migrated',
                   which='friends', method=User.David, count=0, order=['control', 'peer', 'friends', User.David],
                   normal=['peer', 'friends', User.David, 'control'], pinned=['control', 'peer'])
        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob,   [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'check_group_membership', name='Friends', members=members,
                       member_profiles={User.Alice: 'migrated'})
        for side, members in ((User.Alice, [User.Bob]), (User.Bob, [User.Alice])):
            run_action(session, side, 'check_group_membership', which='control', name='Side Room', members=members,
                       member_profiles={User.Alice: 'migrated'})
        run_action(session, User.Alice, 'select_group')
        text = 'Group route after masking releases pin and reorder controls'
        run_action(session, User.Alice, 'send_group_message', text=text)
        for side in (User.Bob, User.David):
            run_action(session, side, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Chuck, 'check_group_message_absent', text=text)
        run_action(session, User.Chuck, 'check_migration_unseen')


if __name__ == '__main__':
    unittest.main()
