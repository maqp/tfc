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

from math import ceil
from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestMessageScheduling(unittest.TestCase):
    """Schedule direct messages through the running local-testing stacks."""

    def test_deliver_rescheduled_message_after_restart_and_discard_deleted_message(self) -> None:
        """Reload the schedule, deliver at the changed deadline, and discard a deleted draft."""
        # Keep the calendar minute unambiguous across daylight-saving transitions.
        self.enterContext(patch.dict(os.environ, {'TZ': 'UTC'}))
        session = load_test_users(self, sides=(User.Alice, User.Bob))
        message = 'Alice scheduled direct message'
        deleted = 'Alice discarded scheduled draft'

        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)

        original = (int(time.time()) // 60 + 2 * 24 * 60) * 60
        run_action(session, User.Alice, 'schedule_message', text=message, value=original)

        # Leave at least 45 seconds for the edits and restart before a real calendar minute.
        deadline = ceil((time.time() + 45) / 60) * 60
        run_action(session, User.Alice, 'schedule_message', text=deleted, value=deadline)
        run_action(session, User.Alice, 'open_message_schedule')
        run_action(session, User.Alice, 'check_scheduled_message', text=message, value=original)
        run_action(session, User.Alice, 'check_scheduled_message', text=deleted, value=deadline)
        run_action(session, User.Alice, 'reschedule_message', text=message, value=deadline)
        run_action(session, User.Alice, 'delete_scheduled_message', text=deleted)
        run_action(session, User.Alice, 'check_scheduled_message', text=message, value=deadline)
        for side in session.sides:
            run_action(session, side, 'check_message_absent', text=message)
            run_action(session, side, 'check_unsaved_message', text=message)

        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'check_message_absent', text=message)
        run_action(session, User.Alice, 'open_message_schedule')
        run_action(session, User.Alice, 'check_scheduled_message', text=message, value=deadline)
        self.assertLess(time.time(), deadline, 'Restart checks crossed the delivery deadline')

        run_action(session, User.Alice, 'check_scheduled_delivery', text=message, value=deadline)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_message', text=message, direction=direction)
            run_action(session, side, 'check_saved_message', text=message)
            run_action(session, side, 'check_message_absent', text=deleted)
            run_action(session, side, 'check_unsaved_message', text=deleted)


if __name__ == '__main__':
    unittest.main()
