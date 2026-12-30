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


class TestGroupMessageSearchHistory(unittest.TestCase):
    """Authenticate saved-only group search after restart without duplicating live matches."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own logged group with protected manual history access."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_bool_setting', setting='ask_password_for_log_access', enabled=True)
            run_action(session, side, 'edit_bool_setting', setting='load_message_log_automatically', enabled=False)
            run_action(session, side, 'save_settings_changes')

    def test_search_saved_group_history_after_restart(self) -> None:
        """Keep saved plaintext hidden after wrong passwords or Cancel, then merge exact saved/live results."""
        session = self.session
        saved   = [f'{side} History orchard saved group café Straße 東京 🙂 <b>literal &amp;</b>' for side in session.sides]
        live    = [f'{side} History orchard live group' for side in session.sides]
        for sender, text in zip(session.sides, saved, strict=True):
            run_action(session, sender, 'send_group_message', text=text, method='paste', count=1)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=text)

        session.restart()
        for side in session.sides:
            run_action(session, side, 'select_group')
        for sender, text in zip(session.sides, live, strict=True):
            run_action(session, sender, 'send_group_message', text=text)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=text)

        for side, own_saved, own_live in zip(session.sides, saved, live, strict=True):
            with self.subTest(viewer=side):
                senders = ['Me' if author == side else author.title() for author in session.sides]
                run_action(session, side, 'search_scoped_messages', profile='main', which='group', text='History orchard',
                           outgoing=[own_live], order=live, senders=senders)
                run_action(session, side, 'prepare_search_authentication',
                           keep=f'Unsent {side} group-history draft café 東京 🙂', missing=saved)
                run_action(session, side, 'open_search_history_authentication', text='History orchard', order=live)
                run_action(session, side, 'reject_search_history_password', text='History orchard', order=live)
                run_action(session, side, 'cancel_search_history_authentication', method='cancel',
                           text='History orchard', order=live)
                run_action(session, side, 'open_search_history_authentication', text='History orchard', order=live)
                run_action(session, side, 'authenticate_search_history', text='History orchard',
                           outgoing=[own_saved, own_live], order=[*saved, *live], senders=[*senders, *senders])
                for query in ('sAvEd', 'CaFÉ', 'STRASSE', '東京 🙂', '<b>literal &amp;</b>'):
                    run_action(session, side, 'search_scoped_messages', profile='main', which='group', method='history',
                               text=query, outgoing=[own_saved], order=saved, senders=senders)
                run_action(session, side, 'search_scoped_messages', profile='main', which='group', method='history',
                           text='History orchard', outgoing=[own_saved, own_live], order=[*saved, *live],
                           senders=[*senders, *senders])


if __name__ == '__main__':
    unittest.main()
