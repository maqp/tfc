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
from tests.end_to_end.common.statics import User


CONTROLS = ['alice saved whisper control', 'bob saved whisper control']
WHISPERS = ['alice private Alt Enter whisper', 'bob private Alt Enter whisper']


class TestWhispers(unittest.TestCase):
    """Deliver live whispers without adding their text to either authenticated packet log."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob, enable logging, and save ordinary messages as privacy controls."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)
        for sender, text in zip(self.session.sides, CONTROLS, strict=True):
            run_action(self.session, sender, 'send_message', text=text)
            for side in self.session.sides:
                run_action(self.session, side, 'check_saved_message', text=text)
        for side in self.session.sides:
            run_action(self.session, side, 'capture_private_log_baseline', order=CONTROLS)

    def test_send_whispers_without_saving_their_text(self) -> None:
        """Use Alt+Enter both ways, require live whisper flags, and exclude plaintext from history and exports."""
        session = self.session
        for (sender, recipient), text in zip(((User.Alice, User.Bob), (User.Bob, User.Alice)), WHISPERS, strict=True):
            with self.subTest(sender=sender):
                run_action(session, sender, 'send_whisper', text=text)
                run_action(session, recipient, 'check_whisper', text=text)
                for side in session.sides:
                    run_action(session, side, 'check_unsaved_message', text=text)
        for phase in ('after whisper delivery', 'after restart'):
            if phase == 'after restart':
                session.restart()
            for side, peer, control in ((User.Alice, User.Bob, CONTROLS[0]), (User.Bob, User.Alice, CONTROLS[1])):
                with self.subTest(viewer=side, phase=phase):
                    run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                    run_action(session, side, 'check_whisper_log_unchanged')
                    if phase == 'after whisper delivery':
                        run_action(session, side, 'reset_history_view')
                    run_action(session, side, 'load_history', method='button', keep=control,
                               missing=WHISPERS, order=CONTROLS)
                    if phase == 'after restart':
                        run_action(session, side, 'export_history', keep=control, missing=WHISPERS, order=CONTROLS)
                    run_action(session, side, 'check_whisper_log_unchanged')

    def test_alt_enter_whispers_multiple_lines_without_saving_them(self) -> None:
        """Deliver the exact private draft and reload only the saved messages after reopening."""
        session = self.session
        text    = 'A private note\n\nKeep this between us'

        run_action(session, User.Alice, 'send_multiline_draft', method='whisper', text=text)
        run_action(session, User.Bob, 'check_whisper', text=text)
        for side in session.sides:
            run_action(session, side, 'check_unsaved_message', text=text)
            run_action(session, side, 'check_whisper_log_unchanged')

        session.restart()
        for side, peer, control in ((User.Alice, User.Bob, CONTROLS[0]), (User.Bob, User.Alice, CONTROLS[1])):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(session, side, 'load_history', method='command', keep=control, missing=[text], order=CONTROLS)

    def test_using_whisper_command_hides_sent_and_canceled_text_from_system_log(self) -> None:
        """Deliver a typed whisper and show only the command in System Log for each attempt."""
        delivered = 'Private text delivered by the whisper command'
        canceled  = 'Private text from a canceled whisper'
        session   = self.session

        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='auth_send_message', enabled=True)
        run_action(session, User.Alice, 'save_settings_changes')
        run_action(session, User.Alice, 'send_whisper', method='command', text=delivered)
        run_action(session, User.Bob, 'check_whisper', text=delivered)
        run_action(session, User.Alice, 'send_whisper', method='cancel', text=canceled)
        for side in session.sides:
            run_action(session, side, 'check_whisper_log_unchanged')

        run_action(session, User.Alice, 'reset_history_view')
        run_action(session, User.Alice, 'check_whisper_command_history', text=delivered, value=canceled)
        for side in session.sides:
            run_action(session, side, 'check_message_absent', text=canceled)


if __name__ == '__main__':
    unittest.main()
