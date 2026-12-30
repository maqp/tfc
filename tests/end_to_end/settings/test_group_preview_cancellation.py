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


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestGroupPreviewCancellation(unittest.TestCase):
    """Keep canceled group policies local and new groups' previews off."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends, turn off direct previews, and create their shared group."""
        self.session = load_test_users(self)

        session = self.session
        for side in session.sides:
            for peer in session.sides:
                if peer != side:
                    run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                               value='prepare', enabled=False)

        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)

    def test_cancel_preview_changes_and_keep_previews_off_for_new_groups(self) -> None:
        """Cancel both toggle directions, then retain independent existing and new policies after restart."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                       value='check', enabled=False)
            for requested, decision, saved in ((True, 'cancel', False), (True, 'save', True),
                                                (False, 'cancel', True), (False, 'save', False)):
                with self.subTest(viewer=side, enabled=requested, decision=decision):
                    run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                               value=decision, enabled=requested)
                    run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                               value='check', enabled=saved)

        # Create the second group while the first group's saved policy is on.
        for side in session.sides:
            with self.subTest(new_group_owner=side):
                run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                           value='save', enabled=True)
                run_action(session, side, 'create_preview_group', text='Fresh Preview Group', which=PEERS[side])
                run_action(session, side, 'message_preview_settings', setting='group', which='Fresh Preview Group',
                           value='check', enabled=False)
                run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                           value='check', enabled=True)
                if side in (User.Bob, User.David):
                    run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                               value='save', enabled=False)

        session.restart()
        for side in session.sides:
            with self.subTest(restarted=side):
                run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                           value='check', enabled=side in (User.Alice, User.Chuck))
                run_action(session, side, 'message_preview_settings', setting='group', which='Fresh Preview Group',
                           value='check', enabled=False)
                run_action(session, side, 'create_preview_group', text='Restart Preview Group', which=PEERS[side])
                run_action(session, side, 'message_preview_settings', setting='group', which='Restart Preview Group',
                           value='check', enabled=False)
                run_action(session, side, 'message_preview_settings', setting='group', which='Friends',
                           value='check', enabled=side in (User.Alice, User.Chuck))
                for peer in session.sides:
                    if peer != side:
                        run_action(session, side, 'message_preview_settings', setting='contact', which=peer,
                                   value='check', enabled=False)


if __name__ == '__main__':
    unittest.main()
