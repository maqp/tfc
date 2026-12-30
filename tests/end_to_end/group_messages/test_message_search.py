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


class TestGroupMessageSearch(unittest.TestCase):
    """Keep exact group search results separate from matching groups, contacts, and profiles."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create two independent four-person groups."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Bob, 'edit_group', which='control', name='Side Room', members=[User.Alice, User.Chuck, User.David])
        for side in (User.Alice, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', which='control', name='Side Room', members=members)

    def test_search_group_messages_without_matching_other_groups_or_profiles(self) -> None:
        """Search all four authors while repeatedly switching groups, contacts, and real profiles."""
        session = self.session
        peers   = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}
        direct  = [f'{side} Scope orchard direct café Straße 東京 🙂 <b>literal &amp;</b>' for side in session.sides]
        for side in session.sides:
            run_action(session, side, 'select_group_contact', which=peers[side])
        for sender, text in zip(session.sides, direct, strict=True):
            run_action(session, sender, 'send_search_message', text=text)
            run_action(session, peers[sender], 'check_message', text=text, direction=MsgDir.Incoming)

        control = ['bob Scope orchard Side Room', 'chuck Scope orchard Side Room']
        for side in session.sides:
            run_action(session, side, 'select_control_group')
        for sender, text in zip((User.Bob, User.Chuck), control, strict=True):
            run_action(session, sender, 'send_control_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_control_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)

        group = [f'{side} Scope orchard Friends café Straße 東京 🙂 <b>literal &amp;</b>' for side in session.sides]
        for side in session.sides:
            run_action(session, side, 'select_group')
        for sender, text in zip(session.sides, group, strict=True):
            run_action(session, sender, 'send_group_message', text=text, method='paste', count=1)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_message', text=text,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)

        # Only the extra profile pair needs a new exchange; the six saved friendships stay intact.
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'create_extra_profile')
        run_action(session, User.Alice, 'create_profile_from_contact')
        run_action(session, User.Bob, 'create_bob_profile')
        alice_id = session.send(User.Alice, 'start_dedicated_contact')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        private = [f'{side} Scope orchard Private café Straße 東京 🙂 <b>literal &amp;</b>' for side in (User.Alice, User.Bob)]
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'select_history_contact', which='private')
        for sender, peer, text in zip((User.Alice, User.Bob), (User.Bob, User.Alice), private, strict=True):
            run_action(session, sender, 'send_search_message', text=text)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'select_history_contact', which='main')

        for side, own in zip(session.sides, group, strict=True):
            with self.subTest(viewer=side):
                senders = ['Me' if author == side else author.title() for author in session.sides]
                run_action(session, side, 'select_group')
                for query in ('sCoPe OrChArD', 'CaFÉ', 'STRASSE', '東京 🙂', '<b>literal &amp;</b>'):
                    run_action(session, side, 'search_scoped_messages', profile='main', which='group', text=query,
                               outgoing=[own], order=group, senders=senders)
                run_action(session, side, 'select_control_group')
                run_action(session, side, 'search_scoped_messages', profile='main', which='control', text='sCoPe OrChArD',
                           outgoing=[text for text in control if text.startswith(side)], order=control,
                           senders=['Me' if author == side else author.title() for author in (User.Bob, User.Chuck)])
                run_action(session, side, 'select_group_contact', which=peers[side])
                pair    = [text for author, text in zip(session.sides, direct, strict=True) if author in (side, peers[side])]
                authors = [author for author in session.sides if author in (side, peers[side])]
                run_action(session, side, 'search_scoped_messages', profile='main', which=peers[side], text='Scope orchard',
                           outgoing=[text for text in pair if text.startswith(side)], order=pair,
                           senders=['Me' if author == side else author.title() for author in authors])
                if side in (User.Alice, User.Bob):
                    run_action(session, side, 'select_history_contact', which='private')
                    run_action(session, side, 'search_scoped_messages', profile='private', which=peers[side],
                               text='Scope orchard', outgoing=[text for text in private if text.startswith(side)],
                               order=private, senders=['Me' if author == side else 'Private ' + author.title()
                                                       for author in (User.Alice, User.Bob)])
                    run_action(session, side, 'select_history_contact', which='main')
                run_action(session, side, 'select_group')
                run_action(session, side, 'search_scoped_messages', profile='main', which='group', text='Scope orchard',
                           outgoing=[own], order=group, senders=senders)


if __name__ == '__main__':
    unittest.main()
