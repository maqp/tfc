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


class TestGroupMessageHistoryDeletion(unittest.TestCase):
    """Remove one local group history while preserving membership and every unrelated installation or chat."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create logged group, Side Room, and direct-contact histories."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        run_action(session, User.Bob, 'create_control_group', which=User.Chuck)
        run_action(session, User.Chuck, 'join_control_group')
        for side, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'save_group_option', which='control', setting='logging', enabled=True)
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        for side in session.sides:
            run_action(session, side, 'select_group')
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_delete_group_history_without_deleting_other_histories(self) -> None:
        """Cancel before confirming local deletion, then retain other logs and new group traffic through restart."""
        control = ['bob Side Room deletion control', 'chuck Side Room deletion reply']
        direct  = ['bob direct deletion control', 'chuck direct deletion reply']
        probes  = ['bob group message after deleting history', 'alice group reply after deleting history']

        session = self.session
        history = [f'{side} group history before local deletion' for side in session.sides]
        for side in (User.Bob, User.Chuck):
            run_action(session, side, 'select_control_group')
        for sender, text in zip((User.Bob, User.Chuck), control, strict=True):
            run_action(session, sender, 'send_control_group_message', text=text)
            for side in (User.Bob, User.Chuck):
                run_action(session, side, 'check_control_group_saved', text=text)
        for side, peer in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, side, 'select_group_contact', which=peer)
        for sender, text in zip((User.Bob, User.Chuck), direct, strict=True):
            run_action(session, sender, 'send_message', text=text)
            for side in (User.Bob, User.Chuck):
                run_action(session, side, 'check_saved_message', text=text)
        for side in session.sides:
            run_action(session, side, 'select_group')
        for sender, text in zip(session.sides, history, strict=True):
            run_action(session, sender, 'send_group_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=text)

        run_action(session, User.Bob, 'load_group_history', method='button', keep=history[1], order=history)
        run_action(session, User.Bob, 'clear_group_selection')
        run_action(session, User.Bob, 'select_group')
        run_action(session, User.Bob, 'check_group_saved', text=history[1])
        run_action(session, User.Bob, 'remove_group_logs', keep=history[1])
        for side in session.sides:
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'check_group_membership', name='Friends', members=members)
            if side != User.Bob:
                for text in history:
                    run_action(session, side, 'check_group_saved', text=text)
        for sender, text in zip((User.Bob, User.Alice), probes, strict=True):
            run_action(session, sender, 'send_group_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_group_saved', text=text)

        session.restart()
        for side, old in zip(session.sides, history, strict=True):
            with self.subTest(viewer=side):
                run_action(session, side, 'select_group')
                order   = probes if side == User.Bob else [*history, *probes]
                keep    = probes[0] if side == User.Bob else old
                missing = [*control, *direct, *(history if side == User.Bob else [])]
                run_action(session, side, 'load_group_history', method='button', keep=keep, order=order, missing=missing)
                run_action(session, side, 'export_group_history', method='ordered', keep=keep, order=order, missing=missing)
        for side, peer, own in ((User.Bob, User.Chuck, direct[0]), (User.Chuck, User.Bob, direct[1])):
            with self.subTest(viewer=side, other_history='direct and Side Room'):
                for text in control:
                    run_action(session, side, 'check_control_group_saved', text=text)
                run_action(session, side, 'select_group_contact', which=peer)
                run_action(session, side, 'load_history', method='button', keep=own, order=direct,
                           missing=[*history, *probes, *control])


if __name__ == '__main__':
    unittest.main()
