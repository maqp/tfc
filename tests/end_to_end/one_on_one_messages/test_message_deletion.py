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


class TestMessageDeletion(unittest.TestCase):
    """Delete sent messages without retaining revisions or losing other messages."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two isolated friends and enable their saved conversation histories."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)

    def test_delete_an_edited_message_from_chat_history_search_and_exports_after_restart(self) -> None:
        """Remove an edited original and its revisions while keeping both friends' other messages."""
        session  = self.session
        original = 'alice deleted original with private details'
        edited   = 'alice deleted replacement with corrected details'
        controls = ['alice kept message before deletion', 'bob kept reply after deletion']
        for sender, text in ((User.Alice, controls[0]), (User.Alice, original), (User.Bob, controls[1])):
            run_action(session, sender, 'send_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
        run_action(session, User.Alice, 'edit_message', text=original, keep=edited)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=edited)
            run_action(session, side, 'load_history', method='command', keep=controls[0] if side == User.Alice else controls[1],
                       order=[controls[0], edited, controls[1]])
        run_action(session, User.Alice, 'delete_message', text=edited)
        for side in session.sides:
            run_action(session, side, 'check_deleted_message', which=User.Alice, missing=[original, edited], order=controls)
            run_action(session, side, 'search_history_messages', text='deleted', order=[], outgoing=[])
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'load_history', method='button',
                       keep=controls[0] if side == User.Alice else controls[1], order=controls, missing=[original, edited])
            run_action(session, side, 'check_deleted_message', which=User.Alice, missing=[original, edited], order=controls)
            run_action(session, side, 'search_history_messages', text='deleted', order=[], outgoing=[])
            run_action(session, side, 'export_history', keep=controls[0] if side == User.Alice else controls[1],
                       missing=[original, edited], order=controls)

    def test_deleting_in_a_private_profile_keeps_the_main_profile_conversation(self) -> None:
        """Keep a deletion request within its sending profile even when it names another profile's message."""
        session  = self.session
        original = 'alice main profile message survives private deletion request'
        private  = 'alice private profile message to delete'
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'send_message', text=original)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=original)
        run_action(session, User.Bob, 'send_message', text='bob main profile control')
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text='bob main profile control')
        run_action(session, User.Alice, 'delete_message', text=original, method='capture')
        run_action(session, User.Alice, 'create_profile_from_contact')
        run_action(session, User.Bob, 'create_bob_profile')
        alice_id = session.send(User.Alice, 'start_dedicated_contact')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for side in session.sides:
            run_action(session, side, 'select_history_contact', which='private')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Alice, 'send_message', text=private)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=private)
        run_action(session, User.Alice, 'delete_message', text=private, method='unrelated_request', which=User.Alice)
        probe = 'alice private profile reply after unrelated deletion'
        run_action(session, User.Alice, 'send_message', text=probe)
        run_action(session, User.Bob, 'check_saved_message', text=probe)
        run_action(session, User.Alice, 'delete_message', text=private)
        for side in session.sides:
            run_action(session, side, 'check_deleted_message', which=User.Alice, missing=private, order=[probe])
            run_action(session, side, 'select_history_contact', which='main')
            run_action(session, side, 'load_history', method='command',
                       keep=original if side == User.Alice else 'bob main profile control', order=[original, 'bob main profile control'])
            run_action(session, side, 'check_saved_message', text=original)

    def test_keep_a_message_when_deletion_cannot_be_queued_then_delete_it_while_editing(self) -> None:
        """Retain the original after a queue failure and restore the draft on successful deletion."""
        session  = self.session
        original = 'alice message retained until deletion can be queued'
        control  = 'alice unrelated message survives retry'
        draft    = 'alice unsent draft restored after deletion'
        for text in (original, control):
            run_action(session, User.Alice, 'send_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
        run_action(session, User.Alice, 'delete_message', text=original, method='queue_failure')
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=original)
        run_action(session, User.Alice, 'open_edit_with_draft', text=original, keep=draft, value='unfinished replacement')
        run_action(session, User.Alice, 'delete_message', text=original, keep=draft)
        for side in session.sides:
            run_action(session, side, 'check_deleted_message', which=User.Alice, missing=original, order=[control])


if __name__ == '__main__':
    unittest.main()
