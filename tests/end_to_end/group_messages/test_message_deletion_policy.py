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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


class TestGroupMessageDeletionPolicy(unittest.TestCase):
    """Apply each member's choice independently for each group-message author."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and give Bob and David opposite choices for two authors."""
        self.session = load_test_users(self)

        session = self.session
        for side, peer, respect in ((User.Bob, User.Alice, False), (User.Bob, User.Chuck, True),
                                    (User.David, User.Alice, True), (User.David, User.Chuck, False)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_deletion_policy', enabled=respect)
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_group_members_can_keep_different_authors_messages_after_deletion_requests(self) -> None:
        """Keep Alice's message only for Bob and Chuck's message only for David, including saved history."""
        session  = self.session
        controls = [f'{side} group policy control' for side in session.sides]
        order    = list(controls)
        for sender, text in zip(session.sides, controls):
            run_action(session, sender, 'send_group_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=text)
        for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
            original = f'{author} group original with individual deletion choices'
            probe    = f'{author} group follow-up after deletion request'
            run_action(session, author, 'send_group_message', text=original)
            order.append(original)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=original)
            run_action(session, author, 'delete_message', text=original)
            run_action(session, author, 'send_group_message', text=probe)
            order.append(probe)
            controls.append(probe)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=probe)
                if side == keeper:
                    run_action(session, side, 'check_retained_group_message', which=author, text=original)
                else:
                    run_action(session, side, 'check_deleted_group_message', which=author,
                               missing=original, order=controls)
        session.restart()
        for side in session.sides:
            run_action(session, side, 'select_group')
            deleted : list[str] = []
            for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
                original = f'{author} group original with individual deletion choices'
                if side != keeper:
                    deleted.append(original)
            expected = [text for text in order if text not in deleted]
            run_action(session, side, 'load_group_history', method='command', keep=f'{side} group policy control',
                       order=expected, missing=deleted)
            for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
                original = f'{author} group original with individual deletion choices'
                action   = 'check_retained_group_message' if side == keeper else 'check_deleted_group_message'
                run_action(session, side, action, which=author, text=original, method='loaded',
                           missing='' if side == keeper else original, order=controls)
            run_action(session, side, 'export_group_history', method='ordered', keep=f'{side} group policy control',
                       order=expected, missing=deleted)


if __name__ == '__main__':
    unittest.main()
