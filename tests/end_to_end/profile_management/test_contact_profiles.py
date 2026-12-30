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


CONTACTS = (User.Bob, User.Chuck, User.David)


class TestContactProfiles(unittest.TestCase):
    """Keep each original peer account independently reachable under Main and Work."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and add the same three peer accounts to Alice's new Work profile."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        for peer in CONTACTS:
            alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=peer)
            peer_id  = session.send(peer, 'add_peer_contact', which=User.Alice, method='work')
            session.wait_result(User.Alice, alice_id)
            session.wait_result(peer, peer_id)

    def test_add_same_contact_to_two_profiles(self) -> None:
        """Preserve distinct profile/contact UIDs and scoped encrypted histories on every original route."""
        session = self.session
        for visit in (0, 1):
            for profile in ('main', 'work'):
                for peer in CONTACTS:
                    with self.subTest(visit=visit, profile=profile, peer=peer):
                        run_action(session, User.Alice, 'select_navigation_contact', profile=profile, which=peer)
                        run_action(session, peer, 'select_navigation_contact', profile='main', which=User.Alice,
                                   method='work' if profile == 'work' else '')
                        run_action(session, User.Alice, 'check_profile_contacts', profile=profile, peers=list(CONTACTS))
                        other    = 'work' if profile == 'main' else 'main'
                        outgoing = f'alice {profile} message to {peer}, visit {visit}'
                        incoming = f'{peer} {profile} reply to alice, visit {visit}'
                        hidden   = [f'alice {other} message to {peer}, visit 0',
                                    f'{peer} {other} reply to alice, visit 0']
                        for side in (User.Alice, peer):
                            if visit == 0:
                                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                                run_action(session, side, 'check_edit_logging', enabled=True)
                            else:
                                order = [f'alice {profile} message to {peer}, visit 0',
                                         f'{peer} {profile} reply to alice, visit 0']
                                run_action(session, side, 'load_history', method='command',
                                           keep=order[0 if side == User.Alice else 1], order=order, missing=hidden)
                        for sender, receiver, text in ((User.Alice, peer, outgoing), (peer, User.Alice, incoming)):
                            run_action(session, sender, 'send_message', text=text)
                            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                            for side in (User.Alice, peer):
                                run_action(session, side, 'check_saved_message', text=text)
                        run_action(session, User.Alice, 'check_conversation_view', keep=outgoing, missing=hidden)
                        run_action(session, peer, 'check_conversation_view', keep=incoming, missing=hidden)


if __name__ == '__main__':
    unittest.main()
