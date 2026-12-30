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


class TestGroupDefaults(unittest.TestCase):
    """Inherit application logging and unread defaults when creating a group."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob installations without pre-existing groups."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_apply_default_logging_and_unread_settings_to_new_groups(self) -> None:
        """Create a logged group without unread counters despite opposite contact policies."""
        session = self.session
        run_action(session, User.Alice, 'prepare_settings_contact')
        run_action(session, User.Alice, 'save_contact_option', setting='logging', enabled=False)
        run_action(session, User.Alice, 'save_contact_option', setting='unread', enabled=True)
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='log_messages_by_default', enabled=True)
        run_action(session, User.Alice, 'edit_bool_setting', setting='show_notifications_by_default', enabled=False)
        run_action(session, User.Alice, 'save_settings_changes')
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'check_new_group_defaults')
        run_action(session, User.Bob, 'join_group')

        # Exercise the inherited policies with delivered traffic, not just their toggles.
        run_action(session, User.Alice, 'prepare_settings_contact')
        text = 'new group inherits logging without unread notifications'
        run_action(session, User.Bob, 'send_group_message', text=text)
        run_action(session, User.Alice, 'check_group_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_group_saved', text=text)
        run_action(session, User.Alice, 'check_group_unread', count=0)
        run_action(session, User.Alice, 'select_group')
        run_action(session, User.Alice, 'check_new_group_defaults')


if __name__ == '__main__':
    unittest.main()
