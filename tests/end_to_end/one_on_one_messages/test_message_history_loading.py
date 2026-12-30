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


class TestMessageHistoryLoading(unittest.TestCase):
    """Require authentication before restoring saved direct-message transcripts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob installations with manually loaded protected logs."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)
            run_action(self.session, side, 'open_settings_dialog')
            run_action(self.session, side, 'edit_bool_setting', setting='ask_password_for_log_access', enabled=True)
            run_action(self.session, side, 'edit_bool_setting', setting='load_message_log_automatically', enabled=False)
            run_action(self.session, side, 'save_settings_changes')

    def test_enter_password_to_load_saved_messages(self) -> None:
        """Cancel protected loading, then authenticate the button and command on both installations."""
        controls = ['alice packet-log saved before loading', 'bob packet-log saved before loading']
        unlogged = 'alice packet-log unlogged before loading'
        whisper  = 'alice packet-log whispered before loading'
        probe    = 'bob packet-log saved loading probe'

        session = self.session
        for sender, text in zip(session.sides, controls, strict=True):
            run_action(session, sender, 'send_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
        for side in session.sides:
            run_action(session, side, 'save_contact_option', setting='logging', enabled=False)
            run_action(session, side, 'check_edit_logging', enabled=False)
        run_action(session, User.Alice, 'send_message', text=unlogged)
        run_action(session, User.Bob, 'check_message', text=unlogged, direction=MsgDir.Incoming)
        for side in session.sides:
            run_action(session, side, 'check_unsaved_message', text=unlogged)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        run_action(session, User.Alice, 'send_whisper', text=whisper)
        run_action(session, User.Bob, 'check_whisper', text=whisper)
        run_action(session, User.Bob, 'send_message', text=probe)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=probe)

        session.restart()
        for side, own_text in zip(session.sides, controls, strict=True):
            with self.subTest(viewer=side):
                run_action(session, side, 'prepare_settings_contact')
                run_action(session, side, 'check_automatic_history', text=own_text, enabled=False)
                run_action(session, side, 'check_log_access_policy', text=own_text, enabled=True)
                run_action(session, side, 'reset_history_view')
                run_action(session, side, 'load_history', method='command', keep=own_text,
                           order=[*controls, probe], missing=[unlogged, whisper])

    def test_load_history_from_selected_local_date(self) -> None:
        """Include local midnight on both endpoints and restore older rows with an earlier date."""
        session    = self.session
        start_date = '2025-03-30'
        before     = 'saved just before midnight'
        midnight   = 'saved at midnight'
        after      = 'saved just after midnight'
        messages   = [before, midnight, after]

        run_action(session, User.Alice, 'seed_dated_history', value=start_date, order=messages)
        run_action(session, User.Alice, 'load_history', method='button', value=start_date,
                   keep=midnight, order=[midnight, after], missing=[before])
        run_action(session, User.Alice, 'check_conversation_view', keep=after, missing=[before])

        run_action(session, User.Alice, 'load_history', method='button', value='2025-03-29',
                   keep=before, order=messages)


if __name__ == '__main__':
    unittest.main()
