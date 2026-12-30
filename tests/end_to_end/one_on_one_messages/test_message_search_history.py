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


SAVED_ALICE = 'History orchard saved Alice café 東京 🙂 <b>literal &amp;</b>'
SAVED_BOB   = 'History orchard saved Bob café 東京 🙂 <b>literal &amp;</b>'
LIVE_ALICE  = 'History orchard live Alice\n' + '\n'.join(f'Alice live transcript line {index:02d}' for index in range(80))
LIVE_BOB    = 'History orchard live Bob\n' + '\n'.join(f'Bob live transcript line {index:02d}' for index in range(80))


class TestMessageSearchHistory(unittest.TestCase):
    """Search saved-only messages after restart with authenticated and manual history access."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob installations and enable their message logs."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_search_saved_history_after_restart(self) -> None:
        """Authenticate saved-only sources and search their literal Unicode text on both endpoints."""
        session = self.session
        self.prepare_history_messages(password_required=True)
        for side, own_saved, own_live in ((User.Alice, SAVED_ALICE, LIVE_ALICE), (User.Bob, SAVED_BOB, LIVE_BOB)):
            with self.subTest(viewer=side):
                run_action(session, side, 'search_direct_messages', text='History orchard',
                           outgoing=[own_live], order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'prepare_search_authentication',
                           keep=f'Unsent {side} saved-history draft café 東京 🙂', missing=[SAVED_ALICE, SAVED_BOB])
                run_action(session, side, 'open_search_history_authentication',
                           text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'authenticate_search_history', text='History orchard',
                           outgoing=[own_saved, own_live], order=[SAVED_ALICE, SAVED_BOB, LIVE_ALICE, LIVE_BOB])
                for query in ('sAvEd', 'CaFÉ', '東京 🙂', '<b>literal &amp;</b>'):
                    run_action(session, side, 'search_history_messages', text=query,
                               outgoing=[own_saved], order=[SAVED_ALICE, SAVED_BOB])

    def test_keep_saved_search_results_hidden_after_wrong_password_or_cancel(self) -> None:
        """Protect saved plaintext through password rejection, cancellation, closure, and navigation."""
        session = self.session
        self.prepare_history_messages(password_required=True)
        for side, own_live in ((User.Alice, LIVE_ALICE), (User.Bob, LIVE_BOB)):
            run_action(session, side, 'search_direct_messages', text='History orchard',
                       outgoing=[own_live], order=[LIVE_ALICE, LIVE_BOB])
            run_action(session, side, 'prepare_search_authentication',
                       keep=f'Unsent {side} protected draft café 東京 🙂', missing=[SAVED_ALICE, SAVED_BOB])

        for side, own_saved, own_live in ((User.Alice, SAVED_ALICE, LIVE_ALICE), (User.Bob, SAVED_BOB, LIVE_BOB)):
            with self.subTest(rejected_and_canceled=side):
                run_action(session, side, 'open_search_history_authentication',
                           text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'reject_search_history_password',
                           text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'cancel_search_history_authentication', method='cancel',
                           text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'search_direct_messages', text='History orchard',
                           outgoing=[own_live], order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'check_search_history_excluded',
                           text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
            for gesture in ('close', 'conversation'):
                with self.subTest(viewer=side, pending_authentication_dismissal=gesture):
                    run_action(session, side, 'open_search_history_authentication',
                               text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                    run_action(session, side, 'cancel_search_history_authentication', method=gesture,
                               text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                    if gesture == 'conversation':
                        run_action(session, side, 'prepare_settings_contact')
                    run_action(session, side, 'search_direct_messages', text='History orchard',
                               outgoing=[own_live], order=[LIVE_ALICE, LIVE_BOB])
                    run_action(session, side, 'check_search_history_excluded',
                               text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
            with self.subTest(authenticated=side):
                run_action(session, side, 'open_search_history_authentication',
                           text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'reject_search_history_password',
                           text='History orchard', order=[LIVE_ALICE, LIVE_BOB])
                run_action(session, side, 'authenticate_search_history', text='History orchard',
                           outgoing=[own_saved, own_live], order=[SAVED_ALICE, SAVED_BOB, LIVE_ALICE, LIVE_BOB])

    def test_turn_history_search_on_and_off_without_duplicate_results_or_losing_unsent_message(self) -> None:
        """Merge overlapping saved/live sources repeatedly while preserving drafts and both scroll positions."""
        session = self.session
        self.prepare_history_messages(password_required=False)
        for side, own_live in ((User.Alice, LIVE_ALICE), (User.Bob, LIVE_BOB)):
            run_action(session, side, 'search_direct_messages', text='History orchard',
                       outgoing=[own_live], order=[LIVE_ALICE, LIVE_BOB])
            run_action(session, side, 'prepare_history_search',
                       keep=f'Unsent {side} history draft café 東京 🙂', missing=[SAVED_ALICE, SAVED_BOB])

        for enabled in (True, False, True, False, True):
            for side, own_saved, own_live in ((User.Alice, SAVED_ALICE, LIVE_ALICE), (User.Bob, SAVED_BOB, LIVE_BOB)):
                with self.subTest(history=enabled, viewer=side):
                    outgoing = [own_saved, own_live] if enabled else [own_live]
                    matches  = [SAVED_ALICE, SAVED_BOB, LIVE_ALICE, LIVE_BOB] if enabled else [LIVE_ALICE, LIVE_BOB]
                    run_action(session, side, 'toggle_history_search', text='History orchard',
                               enabled=enabled, outgoing=outgoing, order=matches)

    def prepare_history_messages(self, *, password_required: bool) -> None:
        """Save both authors' messages, restart without loading logs, then deliver overlapping live rows."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_bool_setting', setting='ask_password_for_log_access',
                       enabled=password_required)
            run_action(session, side, 'edit_bool_setting', setting='load_message_log_automatically', enabled=False)
            run_action(session, side, 'save_settings_changes')
        for sender, peer, text in ((User.Alice, User.Bob, SAVED_ALICE), (User.Bob, User.Alice, SAVED_BOB)):
            run_action(session, sender, 'send_search_message', text=text)
            run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)

        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
        for sender, peer, text in ((User.Alice, User.Bob, LIVE_ALICE), (User.Bob, User.Alice, LIVE_BOB)):
            run_action(session, sender, 'send_search_message', text=text)
            run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)


if __name__ == '__main__':
    unittest.main()
