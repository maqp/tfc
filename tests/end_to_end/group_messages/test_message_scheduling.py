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
import time
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupMessageScheduling(unittest.TestCase):
    """Schedule and send group drafts through the running local-testing stacks."""

    def test_authenticate_scheduling_viewing_and_sending_group_message_now(self) -> None:
        """Protect the pending group draft and deliver it early to group members only."""
        # Keep the calendar minute unambiguous across daylight-saving transitions.
        self.enterContext(patch.dict(os.environ, {'TZ': 'UTC'}))
        session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        message = 'Alice scheduled Friends message'

        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

        run_action(session, User.Alice, 'open_settings_dialog')
        for setting in ('auth_send_message', 'auth_view_scheduled_messages'):
            run_action(session, User.Alice, 'edit_bool_setting', setting=setting, enabled=True)
        run_action(session, User.Alice, 'save_settings_changes')

        deadline = (int(time.time()) // 60 + 2 * 24 * 60) * 60
        run_action(session, User.Alice, 'schedule_message', text=message, value=deadline, enabled=True)
        for side in session.sides:
            run_action(session, side, 'check_message_absent', text=message)

        run_action(session, User.Alice, 'open_message_schedule', enabled=True)
        run_action(session, User.Alice, 'check_scheduled_message', text=message, value=deadline)
        run_action(session, User.Alice, 'send_scheduled_message_now', text=message)
        run_action(session, User.Alice, 'check_scheduled_delivery', text=message)
        self.assertLess(time.time(), deadline, 'Send now did not deliver before the scheduled deadline')

        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_group_message', text=message, direction=direction)
            run_action(session, side, 'check_group_saved', text=message)
        run_action(session, User.Chuck, 'check_group_message_absent', text=message)
        run_action(session, User.Chuck, 'check_group_absent', text=message)


if __name__ == '__main__':
    unittest.main()
