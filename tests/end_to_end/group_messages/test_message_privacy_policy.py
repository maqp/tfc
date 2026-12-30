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
from tests.end_to_end.common.statics import MsgDir, User


class TestGroupMessagePrivacyPolicy(unittest.TestCase):
    """Apply each member's whisper and expiry choices independently by author."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Create a logged group with opposite choices for Alice and Chuck at Bob and David."""
        self.session = load_test_users(self)

        session = self.session
        for side, author, respect in ((User.Bob, User.Alice, False), (User.Bob, User.Chuck, True),
                                      (User.David, User.Alice, True), (User.David, User.Chuck, False)):
            run_action(session, side, 'select_group_contact', which=author)
            for setting in ('whisper', 'expiry'):
                run_action(session, side, 'save_message_privacy_policy', setting=setting, enabled=respect)
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
        for side in session.sides:
            text = f'{side} group privacy control'
            run_action(session, side, 'send_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=text)

    def test_group_members_choose_which_authors_whispers_to_save(self) -> None:
        """Keep Alice's whisper only for Bob and Chuck's only for David, including their edits."""
        session = self.session
        for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
            original = f'{author} group whisper original'
            edited   = f'{author} group whisper replacement'
            run_action(session, author, 'send_privacy_whisper', text=original)
            run_action(session, author, 'capture_privacy_message', text=original)
            for side in session.sides:
                run_action(session, side, 'check_group_privacy_message', which=author, setting='whisper',
                           enabled=side != keeper, direction=MsgDir.Outgoing if side == author else MsgDir.Incoming,
                           text=original, keep=f'{side} group privacy control', revisions=[original])
            run_action(session, author, 'edit_message', text=original, keep=edited)
            for side in session.sides:
                run_action(session, side, 'check_group_privacy_message', which=author, setting='whisper',
                           enabled=side != keeper, direction=MsgDir.Outgoing if side == author else MsgDir.Incoming,
                           text=edited, keep=f'{side} group privacy control', revisions=[original, edited])
        session.restart()
        for side in session.sides:
            run_action(session, side, 'select_group')
            missing : list[str] = []
            kept    : list[str] = []
            for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
                if side == keeper:
                    kept.append(f'{author} group whisper replacement')
                else:
                    missing.extend([f'{author} group whisper original', f'{author} group whisper replacement'])
            run_action(session, side, 'load_group_history', method='command', keep=f'{side} group privacy control',
                       missing=missing, order=kept)
            for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
                run_action(session, side, 'check_group_privacy_message', which=author, setting='whisper',
                           enabled=side != keeper, direction=MsgDir.Outgoing if side == author else MsgDir.Incoming,
                           text=f'{author} group whisper replacement', keep=f'{side} group privacy control', method='loaded',
                           revisions=[f'{author} group whisper original', f'{author} group whisper replacement'])
            run_action(session, side, 'export_group_history', method='ordered', keep=f'{side} group privacy control',
                       missing=missing, order=kept)

    def test_group_members_choose_which_authors_expiry_requests_to_honor(self) -> None:
        """Receive authenticated timed group packets and edits, retaining only each ignored author's copy."""
        session = self.session
        # The normal group composer has no timer; inject deadlines at the authenticated packet boundary.
        for author in (User.Alice, User.Chuck):
            run_action(session, author, 'send_timed_group_message', text=f'{author} group timed original',
                       keep=f'{author} group timed replacement')
        for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
            for side in session.sides:
                run_action(session, side, 'check_group_privacy_message', which=author, setting='expiry',
                           enabled=side != keeper, direction=MsgDir.Outgoing if side == author else MsgDir.Incoming,
                           text=f'{author} group timed replacement', keep=f'{side} group privacy control',
                           revisions=[f'{author} group timed original', f'{author} group timed replacement'])
        for phase in ('live', 'expired'):
            for side in session.sides:
                run_action(session, side, 'select_group')
                run_action(session, side, 'load_group_history', method='command', keep=f'{side} group privacy control')
                for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
                    run_action(session, side, 'check_group_privacy_message', which=author, setting='expiry',
                               enabled=side != keeper, method=phase,
                               direction=MsgDir.Outgoing if side == author else MsgDir.Incoming,
                               text=f'{author} group timed replacement', keep=f'{side} group privacy control',
                               revisions=[f'{author} group timed original', f'{author} group timed replacement'])
        session.restart()
        for side in session.sides:
            run_action(session, side, 'select_group')
            missing : list[str] = []
            kept    : list[str] = []
            for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
                if side == keeper:
                    kept.append(f'{author} group timed replacement')
                else:
                    missing.extend([f'{author} group timed original', f'{author} group timed replacement'])
            run_action(session, side, 'load_group_history', method='command', keep=f'{side} group privacy control',
                       missing=missing, order=kept)
            for author, keeper in ((User.Alice, User.Bob), (User.Chuck, User.David)):
                run_action(session, side, 'check_group_privacy_message', which=author, setting='expiry',
                           enabled=side != keeper, direction=MsgDir.Outgoing if side == author else MsgDir.Incoming,
                           method='expired_loaded', text=f'{author} group timed replacement',
                           keep=f'{side} group privacy control',
                           revisions=[f'{author} group timed original', f'{author} group timed replacement'])
            run_action(session, side, 'export_group_history', method='ordered', keep=f'{side} group privacy control',
                       missing=missing, order=kept)


if __name__ == '__main__':
    unittest.main()
