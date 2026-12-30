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

from src.gui.transmitter.help.help_files import HelpFiles
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestIntegratedHelp(unittest.TestCase):
    """Read Help without losing drafts or approving the operation underneath."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Check the rendered wiki, then restore two friends and select their conversation."""
        self.assertIsNotNone(HelpFiles.wiki_path('Help.md'), 'Install the rendered Transmitter wiki before testing Help')
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def check_messaging(self) -> None:
        """Deliver a fresh message after returning from the workflow's Help."""
        text = f'We can still chat after {self._testMethodName}'
        run_action(self.session, User.Alice, 'select_group_contact', which=User.Bob)
        run_action(self.session, User.Alice, 'send_message', text=text)
        run_action(self.session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_follow_help_articles_and_sections_then_send_the_message_i_was_writing(self) -> None:
        """Resize illustrated articles, follow real links, and send the same retained draft."""
        text = 'Finish this message after reading Help'
        run_action(self.session, User.Alice, 'exercise_help', method='browse', text=text)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(self.session, side, 'check_message', text=text, direction=direction)

    def test_read_installed_help_and_zoom_an_illustration_then_send_my_draft(self) -> None:
        """Read linked wiki articles, return from the enlarged image, and finish the chat draft."""
        text = 'Send this draft after zooming the Data diode configuration illustration'
        run_action(self.session, User.Alice, 'exercise_help', method='installed-wiki', text=text)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(self.session, side, 'check_message', text=text, direction=direction)

    def test_read_migration_help_and_return_to_the_same_contacts_and_new_profile_name(self) -> None:
        """Keep the chosen destination draft and cancel without migrating a contact."""
        run_action(self.session, User.Alice, 'exercise_help', method='migration')
        self.check_messaging()

    def test_read_both_psk_import_guides_without_losing_the_contact_i_am_adding(self) -> None:
        """Browse PSK instructions and keep the account, nickname, and exchange method intact."""
        run_action(self.session, User.Alice, 'exercise_help', method='psk')
        self.check_messaging()

    def test_read_local_key_help_and_return_to_the_same_unsent_setup(self) -> None:
        """Keep the setup controls intact, cancel, and continue chatting with the installed key."""
        run_action(self.session, User.Alice, 'exercise_help', method='local-key')
        self.check_messaging()

    def test_read_export_help_and_return_to_the_file_warning_without_approving_it(self) -> None:
        """Retain the selected file and chat draft, then cancel without exporting plaintext."""
        session = self.session
        source  = session.working_dirs[User.Alice] / 'keep this file private.bin'
        content = b'A file selected for reading Help, not for export.\x00\xff'
        source.write_bytes(content)
        draft = 'Keep writing this after reading export Help'
        run_action(session, User.Alice, 'exercise_help', method='start-declassification', text=draft)
        run_action(session, User.Alice, 'choose_declassification_file', file_name=source.name)
        run_action(session, User.Alice, 'exercise_help', method='declassification', text=draft)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_message', text=draft, direction=direction)
        run_action(session, User.Alice, 'check_declassification_not_exported')
        self.assertEqual(source.read_bytes(), content)
        for side in session.sides:
            self.assertFalse((session.working_dirs[side] / 'Downloads' / 'tfc' / 'declassified').exists())
        self.check_messaging()


if __name__ == '__main__':
    unittest.main()
