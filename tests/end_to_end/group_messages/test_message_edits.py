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


GROUP_MESSAGES = ('alice group before edit', 'alice group original', 'alice group after edit',
                  'bob group before edit',   'bob group original',   'bob group after edit',
                  'chuck group before edit', 'chuck group original', 'chuck group after edit',
                  'david group before edit', 'david group original', 'david group after edit')


class TestGroupMessageEdits(unittest.TestCase):
    """Edit group messages without duplicating rows or losing any member's revisions."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and capture their own freshly created group histories."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for text in GROUP_MESSAGES:
            sender = User(text.split(' ', 1)[0])
            run_action(session, sender, 'send_group_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=text)
        for side in session.sides:
            run_action(session, side, 'load_group_history', method='command', keep=f'{side} group before edit',
                       order=list(GROUP_MESSAGES))
            run_action(session, side, 'capture_group_edit', text=f'{side} group original', order=list(GROUP_MESSAGES))

    def test_show_long_unicode_group_message_edits_to_all_group_members(self) -> None:
        """Deliver multipart edits to all three peers, then reload and export each history."""
        random_text = ''.join(random.Random(20261017).choices(string.ascii_letters + string.digits, k=3000))
        replacement = 'alice group multipart edit: ' + random_text + ' — café e\u0301 東京 👩🏽\u200d💻 🙂'
        order       = self.edit_group_message(replacement, minimum_packets=2)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'load_group_history', method='command', keep=f'{side} group before edit',
                       order=order, missing=GROUP_MESSAGES[1])
            run_action(session, side, 'export_group_history', keep=f'{side} group before edit',
                       order=[replacement] if side == User.Alice else [], missing=GROUP_MESSAGES[1])
            run_action(session, side, 'check_group_edit', which=User.Alice, text=replacement, order=order,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming,
                       count=6 if side == User.Alice else 2)

    def test_read_previous_group_message_versions_on_each_receiver(self) -> None:
        """Inspect original/edit text and timestamps on every live and reloaded Receiver."""
        replacement = 'alice group replacement for three recipients: café 東京 🙂'
        order       = self.edit_group_message(replacement)
        revisions   = [GROUP_MESSAGES[1], replacement]

        session = self.session
        for side in session.sides:
            run_action(session, side, 'check_group_revision_view', which=User.Alice, method='receiver', order=revisions)
        run_action(session, User.Alice, 'check_group_revision_view', which=User.Alice, method='transmitter', order=revisions)
        for side in session.sides:
            run_action(session, side, 'load_group_history', method='command', keep=f'{side} group before edit',
                       order=order, missing=GROUP_MESSAGES[1])
            run_action(session, side, 'check_group_revision_view', which=User.Alice, method='receiver',
                       setting='history', order=revisions)
        run_action(session, User.Alice, 'check_group_revision_view', which=User.Alice, method='transmitter',
                   setting='history', order=revisions)

    def test_cancel_group_message_edit_and_restore_unsent_message(self) -> None:
        """Cancel each member's edit without changing drafts, history, or multicast logs."""
        session = self.session
        for side in session.sides:
            with self.subTest(sender=side):
                original    = f'{side} group original'
                draft       = f'{side} unsent group draft: café 東京 🙂'
                replacement = f'{side} discarded group replacement: Grüße 雪 🌍'

                run_action(session, side, 'open_edit_with_draft', text=original, keep=draft, value=replacement)
                run_action(session, side, 'cancel_and_reject_empty_edits', text=original, keep=draft, method='cancel')
                for member in session.sides:
                    run_action(session, member, 'check_unsubmitted_group_edit', missing=replacement)

    def edit_group_message(
            self,
            replacement     : str,
            *,
            minimum_packets : int = 1,
            ) -> list[str]:
        """Edit Alice's original and check every member's unchanged rows and packet delivery."""
        session = self.session
        order   = list(GROUP_MESSAGES)
        run_action(session, User.Alice, 'edit_message', text=order[1], keep=replacement)
        order[1] = replacement
        # Wait for each peer before requiring all three returned multicast copies at Alice.
        for side in (User.Bob, User.Chuck, User.David, User.Alice):
            count = minimum_packets * 3 if side == User.Alice else minimum_packets
            run_action(session, side, 'check_group_edit', which=User.Alice, text=replacement, order=order,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=count)
        return order


if __name__ == '__main__':
    unittest.main()
