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
from tests.end_to_end.common.statics import MsgDir, User


class TestMessageForwarding(unittest.TestCase):
    """Review and explicitly send exact copies while preserving each original."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice, Bob, and Chuck with their existing contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice), (User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_self_destruct_contact', which=peer)
            self.enable_logging(self.session, side)

    def test_forward_message_to_same_conversation_and_another_contact(self) -> None:
        """Require reviewed explicit sends and retain the source for both destinations."""
        session = self.session
        for destination in (User.Bob, User.Chuck):
            with self.subTest(destination=destination):
                original = f'alice original forwarded to {destination}'
                run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
                self.prepare_source(session, original)
                self.confirm_forward(session, original, destination)
                for side, peer, direction in ((User.Alice, destination, MsgDir.Outgoing),
                                              (destination, User.Alice, MsgDir.Incoming)):
                    run_action(session, side, 'check_forwarded_delivery', profile='main', which=peer, text=original,
                               direction=direction, count=2 if destination == User.Bob else 1)
                    run_action(session, side, 'check_forwarding_history', count=1)
                spectator = User.Chuck if destination == User.Bob else User.Bob
                run_action(session, spectator, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'check_forward_source')

    def test_forward_long_unicode_message_without_changing_original(self) -> None:
        """Retain exact multiline/Unicode text and original records through multipart copies."""
        random_text = ''.join(random.Random(20261020).choices(string.ascii_letters + string.digits, k=6000))
        payloads    = [('multiline', 'alice multiline forwarding:\n  Indented\tcolumn\n\nLast line: café 東京', 1),
                       ('multipart', 'alice multipart forwarding: ' + random_text + '\nLast line: Grüße 雪 🌍', 2),
                       ('emoji', 'alice emoji forwarding: 🙂 👩🏽\u200d💻 👨\u200d👩\u200d👧\u200d👦 🇫🇮 ❄️ café e\u0301', 1)]

        session = self.session
        for kind, original, minimum_packets in payloads:
            with self.subTest(text=kind):
                run_action(session, User.Alice, 'send_forwarding_source', text=original)
                for side in (User.Alice, User.Bob):
                    run_action(session, side, 'check_saved_message', text=original)
                self.capture_source_baseline(session, original)
                self.confirm_forward(session, original, User.Bob)
                for side, peer, direction in ((User.Alice, User.Bob, MsgDir.Outgoing), (User.Bob, User.Alice, MsgDir.Incoming)):
                    run_action(session, side, 'check_forwarded_delivery', profile='main', which=peer, text=original,
                               direction=direction, count=2)
                    run_action(session, side, 'check_forwarding_history', count=minimum_packets)
                run_action(session, User.Chuck, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'check_forward_source')

    def test_forward_edited_message_using_latest_text(self) -> None:
        """Forward the current multiline text and reload the same copy after reopening."""
        original = 'alice original before forwarding edit'
        edited   = 'alice latest forwarding edit: café 東京 🙂\nSecond line after editing'
        reply    = 'Chuck received the forwarded message'

        session = self.session
        self.prepare_source(session, original)
        run_action(session, User.Alice, 'edit_message', text=original, keep=edited)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=edited)
        self.capture_source_baseline(session, edited)
        self.confirm_forward(session, edited, User.Chuck)
        for side, peer, direction in ((User.Alice, User.Chuck, MsgDir.Outgoing), (User.Chuck, User.Alice, MsgDir.Incoming)):
            run_action(session, side, 'check_forwarded_delivery', profile='main', which=peer, text=edited,
                       direction=direction, count=1)
            run_action(session, side, 'check_forwarding_history', count=1)
        run_action(session, User.Bob, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'check_forward_source')

        run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Chuck)
        run_action(session, User.Chuck, 'select_navigation_contact', profile='main', which=User.Alice)
        run_action(session, User.Chuck, 'send_message', text=reply)
        for side in (User.Alice, User.Chuck):
            run_action(session, side, 'check_saved_message', text=reply)

        session.restart()
        for side, peer, sent in ((User.Alice, User.Chuck, edited), (User.Chuck, User.Alice, reply)):
            run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(session, side, 'load_history', method='command', keep=sent, missing=[original],
                       order=[edited, reply])

    def test_forwarding_slash_commands_sends_the_text_after_editing_or_canceling_an_edit(self) -> None:
        """Deliver command-looking drafts literally, including after Cancel restores one."""
        original = 'Original message before editing its text to /wipe'
        command  = '/wipe'
        earlier  = 'Earlier message in the forwarding destination'
        session  = self.session

        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Chuck)
        run_action(session, User.Alice, 'send_message', text=earlier)
        run_action(session, User.Chuck, 'check_saved_message', text=earlier)
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
        self.prepare_source(session, original)
        run_action(session, User.Alice, 'edit_message', text=original, keep=command)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=command)

        for replacement in ('/reset', ''):
            with self.subTest(forwarded=replacement or command):
                run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
                self.capture_source_baseline(session, command)
                run_action(session, User.Alice, 'open_forwarding', text=command, keep='Previous unsent draft')
                run_action(session, User.Alice, 'choose_forwarding_destination', text=command, profile='main',
                           which=User.Chuck)
                if replacement:
                    run_action(session, User.Alice, 'open_edit_with_draft', method='forward', text=earlier,
                               keep=command, value='Unsubmitted edit to the earlier message')
                    run_action(session, User.Alice, 'cancel_and_reject_empty_edits', method='cancel', keep=command)
                for side in session.sides:
                    run_action(session, side, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'send_forwarded_draft', text=command, value=replacement, profile='main',
                           which=User.Chuck)
                for side, peer, direction in ((User.Alice, User.Chuck, MsgDir.Outgoing), (User.Chuck, User.Alice, MsgDir.Incoming)):
                    run_action(session, side, 'check_forwarded_delivery', profile='main', which=peer,
                               text=replacement or command, direction=direction, count=1)
                run_action(session, User.Alice, 'check_conversation_view', keep=earlier,
                           missing=['Unsubmitted edit to the earlier message'])
                run_action(session, User.Bob, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'check_forward_source')

    def prepare_source(
            self,
            session  : FunctionalitySession,
            original : str,
            ) -> None:
        """Deliver the original to Main Bob and pin every installation before opening Forward."""
        run_action(session, User.Alice, 'send_message', text=original)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=original)
        self.capture_source_baseline(session, original)

    @staticmethod
    def capture_source_baseline(
            session  : FunctionalitySession,
            original : str,
            ) -> None:
        """Pin source delivery after each actual destination-policy change has completed."""
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', profile='main', text=original,
                       which=User.Bob if side == User.Alice else User.Alice,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=0 if side == User.Chuck else 1)

    @staticmethod
    def confirm_forward(
            session     : FunctionalitySession,
            original    : str,
            destination : str,
            *,
            profile     : str = 'main',
            ) -> None:
        """Replace a previous draft, prove no messages were sent, then explicitly click Send."""
        run_action(session, User.Alice, 'open_forwarding', text=original, keep='Previous unsent forwarding draft')
        run_action(session, User.Alice, 'choose_forwarding_destination', text=original, profile=profile, which=destination)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'send_forwarded_draft', text=original, profile=profile, which=destination)

    @staticmethod
    def enable_logging(
            session : FunctionalitySession,
            side    : User,
            ) -> None:
        """Wait for both endpoint policies before taking physical-log snapshots."""
        run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, side, 'check_edit_logging', enabled=True)


if __name__ == '__main__':
    unittest.main()
