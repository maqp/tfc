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


class TestCommandValidation(unittest.TestCase):
    """Reject malformed and unknown commands without sending or changing conversations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select independent Alice/Bob and Chuck/David chats."""
        self.session = load_test_users(self)

        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.David), (User.David, User.Chuck)):
            run_action(self.session, side, 'select_group_contact', which=peer)

    def test_completing_about_in_the_expanded_message_box_opens_it_on_the_next_enter(self) -> None:
        """Accept the suggested command before submitting it."""
        run_action(self.session, User.Alice, 'complete_command_in_expanded_composer')

    def test_choosing_remove_logs_shows_the_full_contact_address_and_waits_for_confirmation(self) -> None:
        """Read the full suggestion and keep the saved message when canceling Remove logs."""
        session = self.session
        text    = 'Keep this message when Remove logs is canceled'
        run_action(session, User.Alice, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_saved_message', text=text)

        for layout in ('narrow', 'expanded'):
            with self.subTest(message_box=layout):
                run_action(session, User.Alice, 'complete_remove_logs_command', method=layout, keep=text)

    def test_reject_invalid_commands_without_sending_them(self) -> None:
        """Keep every live history and physical packet log unchanged after rejected commands."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', count=0,
                       text='invalid command no-send baseline')
        for side in session.sides:
            with self.subTest(installation=side):
                run_action(session, side, 'check_bad_commands')
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.David), (User.David, User.Chuck)):
            text = f'{sender} valid message after command rejections'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
            for spectator in session.sides:
                if spectator not in (sender, receiver):
                    run_action(session, spectator, 'check_message_absent', text=text)

    def test_adding_extra_words_to_commands_keeps_the_draft_and_leaves_the_chat_unchanged(self) -> None:
        """Reject extra arguments before any command prompts, sends, or changes the chat."""
        session = self.session
        run_action(session, User.Alice, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Alice, 'check_edit_logging', enabled=True)
        text = 'Saved message before rejecting trailing command arguments'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'capture_forwarding_baseline', count=0, text='trailing command baseline')

        no_arguments = ('file', 'about', 'add', 'connect', 'settings', 'localkey', 'verify', 'cmd',
                        'psk', 'clear', 'reset', 'cf', 'cm', 'exit', 'wipe')
        cases: list[tuple[str, str]] = []
        cases.extend((f'/{command} unexpected', 'does not accept arguments') for command in no_arguments)
        cases.extend((f'/{command} off all unexpected', f'Usage: /{command} on|off [all]')
                     for command in ('logging', 'notify'))
        cases.extend((f'/store {mode} all unexpected', 'Usage: /store on|manual|off [all]')
                     for mode in ('off', 'manual'))
        cases.extend((f'/{command} 2 unexpected', 'Expected at most one message count')
                     for command in ('history', 'export'))
        cases.extend((f'/passwd {target} unexpected', 'Expected exactly one target system')
                     for target in ('tx', 'rx'))
        for command, feedback in cases:
            with self.subTest(command=command):
                run_action(session, User.Alice, 'check_rejected_command', text=command, value=feedback)

        run_action(session, User.Alice, 'check_edit_logging', enabled=True)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_forwarding_unsent')

    def test_sending_an_oversized_message_or_whisper_keeps_the_full_draft(self) -> None:
        """Reject full pasted drafts and deliver the next message without a clipped copy."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', count=0, text='oversized draft baseline')
        run_action(session, User.Alice, 'check_oversized_drafts')
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')

        text = 'A valid message after rejecting oversized drafts'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        for side in (User.Chuck, User.David):
            run_action(session, side, 'check_forwarding_unsent')


if __name__ == '__main__':
    unittest.main()
