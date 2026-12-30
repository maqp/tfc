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


class TestProfileMessageSearch(unittest.TestCase):
    """Keep open search queries and matching messages within their owning profile."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and create their independent Private conversation."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'create_profile_from_contact')
        run_action(session, User.Bob, 'create_bob_profile')
        alice_id = session.send(User.Alice, 'start_dedicated_contact')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for profile in ('main', 'private'):
            for side in session.sides:
                run_action(session, side, 'select_history_contact', which=profile)
            for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                text = f'Profile orchard {profile.title()} {sender.title()}: café 東京 🙂 <b>literal</b>'
                run_action(session, sender, 'send_search_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_switch_profiles_without_showing_search_results_from_previous_profile(self) -> None:
        """Close both old searches on switching, then match exact scoped rows and sender labels."""
        session = self.session
        for profile in ('private', 'main', 'private', 'main'):
            for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                with self.subTest(profile=profile, viewer=side):
                    run_action(session, side, 'select_history_contact', which=profile)
                    run_action(session, side, 'check_fresh_search_form')
                    alice_text = f'Profile orchard {profile.title()} Alice: café 東京 🙂 <b>literal</b>'
                    bob_text   = f'Profile orchard {profile.title()} Bob: café 東京 🙂 <b>literal</b>'
                    peer_name  = ('Private ' if profile == 'private' else '') + peer.title()
                    senders    = ['Me', peer_name] if side == User.Alice else [peer_name, 'Me']
                    own_text   = alice_text if side == User.Alice else bob_text
                    run_action(session, side, 'search_scoped_messages', profile=profile, which=peer,
                               text='pRoFiLe OrChArD', outgoing=[own_text],
                               order=[alice_text, bob_text], senders=senders)
                    other = 'main' if profile == 'private' else 'private'
                    run_action(session, side, 'search_scoped_messages', profile=profile, which=peer,
                               text=f'Profile orchard {other.title()}', outgoing=[], order=[])
                    run_action(session, side, 'search_scoped_messages', profile=profile, which=peer,
                               text='CAFÉ 東京 🙂 <b>literal</b>', outgoing=[own_text],
                               order=[alice_text, bob_text], senders=senders)


if __name__ == '__main__':
    unittest.main()
