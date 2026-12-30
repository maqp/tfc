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


class TestCrossProfileForwarding(unittest.TestCase):
    """Review cross-profile copies before sending without changing either original."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and establish an independent Private friendship."""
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
        for profile in ('private', 'main'):
            for side in session.sides:
                run_action(session, side, 'select_history_contact', which=profile)
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(session, side, 'check_edit_logging', enabled=True)

    def test_forward_message_to_contact_under_another_profile(self) -> None:
        """Browse without activating, confirm without sending, then deliver one fresh scoped copy."""
        session = self.session
        for source, destination in (('main', 'private'), ('private', 'main')):
            with self.subTest(source=source, destination=destination):
                for side in session.sides:
                    run_action(session, side, 'select_history_contact', which=destination)
                control = f'alice logged {destination} forwarding control'
                run_action(session, User.Alice, 'send_message', text=control)
                for side in session.sides:
                    run_action(session, side, 'check_saved_message', text=control)
                    run_action(session, side, 'select_history_contact', which=source)
                original = f'alice {source} original forwarded to {destination}: café 東京 🙂'
                run_action(session, User.Alice, 'send_forwarding_source', text=original)
                for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'check_saved_message', text=original)
                    run_action(session, side, 'capture_forwarding_baseline', profile=source, which=peer,
                               text=original, direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                run_action(session, User.Alice, 'open_forwarding', text=original, keep='Prior cross-profile draft')
                run_action(session, User.Alice, 'choose_forwarding_destination', text=original,
                           profile=destination, which=User.Bob)
                for side in session.sides:
                    run_action(session, side, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'send_forwarded_draft', text=original, profile=destination, which=User.Bob)
                run_action(session, User.Bob, 'select_history_contact', which=destination)
                for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'check_forwarded_delivery', profile=destination, which=peer,
                               text=original, direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                    run_action(session, side, 'check_forwarding_history', count=1)
                run_action(session, User.Alice, 'select_history_contact', which=source)
                run_action(session, User.Alice, 'check_forward_source')


if __name__ == '__main__':
    unittest.main()
