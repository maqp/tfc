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


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestPasswordChangeFavorites(unittest.TestCase):
    """Reencrypt exact favorites and reopen them from direct and group composers."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own group for checking the shared favorites store."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

    def test_keep_emoji_favorites_after_changing_master_password_and_restarting(self) -> None:
        """Rekey both endpoints, reject obsolete logins, and retain every exact favorite in its saved order."""
        samples = ['😀', '👍', '👍🏽', '❤️', '🇫🇮', '👩‍💻']
        orders: dict[str, list[str]] = {}

        session = self.session
        for index, viewer in enumerate(session.sides):
            orders[viewer] = []
            for emoji in samples[index:] + samples[:index]:
                orders[viewer].append(emoji)
                run_action(session, viewer, 'exercise_emoji_favorites', which=PEERS[viewer], setting='contact',
                           method='star', value=emoji, enabled=True, order=orders[viewer].copy())
            run_action(session, viewer, 'check_emoji_favorites_rekey', method='before', order=orders[viewer].copy())
            with self.subTest(viewer=viewer, phase='rekeyed'):
                for endpoint in ('transmitter', 'receiver'):
                    run_action(session, viewer, 'change_master_password', which=endpoint)
                run_action(session, viewer, 'check_emoji_favorites_rekey', method='after', order=orders[viewer].copy())

        session.restart(password_changed=True)
        for viewer in session.sides:
            run_action(session, viewer, 'check_emoji_favorites_rekey', method='after', order=orders[viewer].copy())
            for kind in ('contact', 'group'):
                with self.subTest(viewer=viewer, recipient=kind, phase='new-password-login'):
                    run_action(session, viewer, 'sort_emoji_favorites', which=PEERS[viewer], setting=kind,
                               method='check', order=orders[viewer].copy())

        for sender in session.sides:
            receiver = PEERS[sender]
            for side, peer in ((sender, receiver), (receiver, sender)):
                run_action(session, side, 'select_group_contact', which=peer)
            text = f'{sender} after favorites password change and restart'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
