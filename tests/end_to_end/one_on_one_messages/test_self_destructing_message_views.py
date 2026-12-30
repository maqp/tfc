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

import json
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestSelfDestructingMessageViews(unittest.TestCase):
    """Discard expired sources from edits, revision viewers, forwarding, and search."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_edit_message_without_delaying_when_it_and_previous_versions_disappear(self) -> None:
        """Keep edits on the original deadline and close plaintext editors/viewers."""
        revisions = ['Timed edit original', 'Timed edit first revision', 'Timed edit final revision']

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'send_message', text=f'{side} edit expiry control')
        run_action(session, User.Alice, 'save_self_destruct_timer', value=60)
        run_action(session, User.Alice, 'send_message', text=revisions[0])
        run_action(session, User.Alice, 'check_message_deadline', text=revisions[0], direction=MsgDir.Outgoing, count=60)
        record   = json.loads((session.shared / 'alice.message_deadline.json').read_text(encoding='utf-8'))
        deadline = int(record['delete_at'])
        run_action(session, User.Bob, 'check_message_deadline', text=revisions[0],
                   direction=MsgDir.Incoming, value=deadline)
        for side in session.sides:
            run_action(session, side, 'load_history', method='command', keep=f'{side} edit expiry control')
        for index in (1, 2):
            run_action(session, User.Alice, 'edit_message', text=revisions[index - 1],
                       keep=revisions[index])
            for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
                run_action(session, side, 'check_timed_revisions', text=revisions[index],
                           direction=direction, value=deadline, order=revisions[:index + 1])
        run_action(session, User.Alice, 'open_expiring_edit', text=revisions[-1], keep='Unsent draft to restore')
        for side, endpoint in ((User.Alice, 'transmitter'), (User.Alice, 'receiver'), (User.Bob, 'receiver')):
            run_action(session, side, 'open_expiring_revisions', method=endpoint, order=revisions)
        for side in session.sides:
            run_action(session, side, 'wait_timed_edit_cleanup', value=deadline, missing=revisions,
                       keep=f'{side} edit expiry control', method='edit',
                       text='Unsent draft to restore' if side == User.Alice else '')
            run_action(session, side, 'load_history', method='command', missing=revisions,
                       keep=f'{side} edit expiry control')
            run_action(session, side, 'export_history', missing=revisions, keep=f'{side} edit expiry control')

    def test_refuse_searching_or_forwarding_message_that_disappears_while_menu_is_open(self) -> None:
        """Close forwarding and both endpoint search results on their source expiry."""
        texts = ['Timed view Alice source', 'Timed view Bob source']

        session = self.session

        deadlines: list[int] = []
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'send_message', text=f'{side} view expiry control')
            run_action(session, side, 'save_self_destruct_timer', value=60)
        for side, peer, text in zip(session.sides, reversed(session.sides), texts, strict=True):
            run_action(session, side, 'send_message', text=text)
            run_action(session, side, 'check_message_deadline', text=text, direction=MsgDir.Outgoing, count=60)
            record   = json.loads((session.shared / f'{side}.message_deadline.json').read_text(encoding='utf-8'))
            deadline = int(record['delete_at'])
            run_action(session, peer, 'check_message_deadline', text=text, direction=MsgDir.Incoming, value=deadline)
            deadlines.append(deadline)
        for side in session.sides:
            run_action(session, side, 'load_history', method='command', keep=f'{side} view expiry control')
        run_action(session, User.Alice, 'open_expiring_forward', text=texts[0], value=deadlines[0])
        run_action(session, User.Bob, 'open_expiring_search', text='Timed view', order=texts)
        for side in session.sides:
            run_action(session, side, 'wait_timed_edit_cleanup', value=max(deadlines), missing=texts,
                       keep=f'{side} view expiry control', method='views')
            run_action(session, side, 'load_history', method='command', missing=texts,
                       keep=f'{side} view expiry control')

    def test_remove_expired_edits_from_open_and_fresh_search_results(self) -> None:
        """Expire real edited and unedited sources while keeping untimed matches searchable."""
        controls  = ['alice Expiring orchard untimed control', 'bob Expiring orchard untimed control']
        original  = 'alice Previous orchard timed original'
        edited    = 'alice Expiring orchard edited café 東京 🙂 <b>literal</b>'
        bob_timed = 'bob Expiring orchard timed source'

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)

        # Establish the expected transcript order on both Receivers before starting the timers.
        for side, peer, control in zip(session.sides, reversed(session.sides), controls, strict=True):
            run_action(session, side, 'send_message', text=control)
            run_action(session, peer, 'check_saved_message', text=control)

        run_action(session, User.Alice, 'save_self_destruct_timer', value=60)
        run_action(session, User.Alice, 'send_message', text=original)
        run_action(session, User.Alice, 'check_message_deadline', text=original, direction=MsgDir.Outgoing, count=60)
        record         = json.loads((session.shared / 'alice.message_deadline.json').read_text(encoding='utf-8'))
        alice_deadline = int(record['delete_at'])
        run_action(session, User.Bob, 'check_message_deadline', text=original,
                   direction=MsgDir.Incoming, value=alice_deadline)
        for side, control in zip(session.sides, controls, strict=True):
            run_action(session, side, 'load_history', method='command', keep=control)
        run_action(session, User.Alice, 'edit_message', text=original, keep=edited)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_timed_revisions', text=edited, direction=direction,
                       value=alice_deadline, order=[original, edited])
        run_action(session, User.Bob, 'save_self_destruct_timer', value=60)
        run_action(session, User.Bob, 'send_message', text=bob_timed)
        run_action(session, User.Bob, 'check_message_deadline', text=bob_timed, direction=MsgDir.Outgoing, count=60)
        record       = json.loads((session.shared / 'bob.message_deadline.json').read_text(encoding='utf-8'))
        bob_deadline = int(record['delete_at'])
        run_action(session, User.Alice, 'check_message_deadline', text=bob_timed, direction=MsgDir.Incoming, value=bob_deadline)

        order = [*controls, edited, bob_timed]
        for side, control, timed in zip(session.sides, controls, (edited, bob_timed), strict=True):
            run_action(session, side, 'load_history', method='command', keep=control, order=order)
            run_action(session, side, 'search_history_messages', text='Previous orchard', outgoing=[], order=[])
            run_action(session, side, 'search_history_messages', text='Expiring orchard',
                       outgoing=[control, timed], order=order)

        # Arm both observers before either real one-minute deadline can close the views.
        waits: dict[User, str] = {}
        for side, control in zip(session.sides, controls, strict=True):
            waits[side] = session.send(side, 'wait_search_expiry', text='Expiring orchard', order=order,
                                       value=max(alice_deadline, bob_deadline), missing=[original, edited, bob_timed],
                                       keep=control, method='views')
        for side, command in waits.items():
            session.wait_result(side, command)
        for side, control in zip(session.sides, controls, strict=True):
            for query in ('Previous orchard', 'edited café 東京 🙂', 'timed source', 'Expiring orchard'):
                with self.subTest(viewer=side, after_expiry=query):
                    matches = query == 'Expiring orchard'
                    run_action(session, side, 'search_history_messages', text=query,
                               outgoing=[control] if matches else [], order=controls if matches else [])


if __name__ == '__main__':
    unittest.main()
