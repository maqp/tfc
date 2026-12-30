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

import random
import string
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


class TestMessageEditEligibility(unittest.TestCase):
    """Expose Edit only for eligible outgoing delivered messages."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_refuse_editing_received_messages_files_and_system_messages(self) -> None:
        """Inspect real context menus and verify cancellation cannot deliver its plaintext."""
        original = 'alice eligible sent message before menu checks'
        control  = 'bob received message for menu checks'
        canceled = 'alice canceled pending send for edit menu checks'
        probe    = 'alice fresh delivered probe after cancellation'
        blocker  = 'alice multipart cancellation blocker: ' + ''.join(
            random.Random(20261016).choices(string.ascii_letters + string.digits, k=3000))

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for side, text in ((User.Alice, original), (User.Bob, control)):
            run_action(session, side, 'send_message', text=text)
            for endpoint_side in session.sides:
                run_action(session, endpoint_side, 'check_saved_message', text=text)
        # Exercise a usable Edit action before asserting its absence on ineligible rows.
        run_action(session, User.Alice, 'open_edit_with_draft', text=original, keep='', value='discarded')
        run_action(session, User.Alice, 'cancel_and_reject_empty_edits', text=original, keep='')
        for side, text in ((User.Alice, control), (User.Bob, original)):
            run_action(session, side, 'check_uneditable_row', method='receiver', setting='received', text=text)
        file_name = 'edit-menu-attachment.bin'
        run_action(session, User.Bob, 'save_contact_option', setting='file_reception', enabled=True)
        run_action(session, User.Bob, 'watch_incoming_file')
        check_id = session.send(User.Bob, 'check_file', file_name=file_name)
        run_action(session, User.Alice, 'send_file', file_name=file_name)
        session.wait_result(User.Bob, check_id)
        for side, endpoint in ((User.Alice, 'transmitter'), (User.Bob, 'receiver')):
            run_action(session, side, 'check_uneditable_row', method=endpoint, setting='file', text=file_name)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'send_and_cancel_masked_message', text=canceled, keep=blocker)
        run_action(session, User.Alice, 'check_uneditable_row', method='transmitter', setting='canceled', text=canceled)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(session, User.Alice, 'send_message', text=probe)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=probe)
            run_action(session, side, 'check_canceled_message_absent', text=canceled, keep=probe)
        run_action(session, User.Alice, 'show_system_log')
        run_action(session, User.Alice, 'check_uneditable_row', method='transmitter', setting='system', text='/cm')
        run_action(session, User.Alice, 'check_uneditable_row', method='receiver', setting='system')


if __name__ == '__main__':
    unittest.main()
