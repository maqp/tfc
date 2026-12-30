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


class TestMessageEditCancellation(unittest.TestCase):
    """Reject unsent edits without losing the preceding direct-chat draft."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_cancel_message_edit_and_restore_unsent_message(self) -> None:
        """Cancel a replacement without changing drafts, revisions, or encrypted logs."""
        self.exercise_rejected_edits(cancel_only=True)

    def test_refuse_empty_message_edit_without_losing_unsent_message(self) -> None:
        """Reject empty/whitespace edits through both Send and Enter and retain the draft."""
        self.exercise_rejected_edits(cancel_only=False)

    def exercise_rejected_edits(self, *, cancel_only: bool) -> None:
        """Keep drafts and original histories when edits are canceled or contain no text."""
        original    = 'alice original before rejected edits'
        control     = 'bob rejected edits control'
        draft       = 'Unsent previous draft: café 東京 🙂'
        replacement = 'Discarded edit replacement: Grüße 雪 🌍'
        order       = [original, control]

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for side, text in ((User.Alice, original), (User.Bob, control)):
            run_action(session, side, 'send_message', text=text)
            for endpoint in session.sides:
                run_action(session, endpoint, 'check_saved_message', text=text)
        for side, text in ((User.Alice, original), (User.Bob, control)):
            run_action(session, side, 'load_history', method='command', keep=text, order=order)
            run_action(session, side, 'capture_direct_edit', text=text, order=order)
        run_action(session, User.Alice, 'open_edit_with_draft', text=original, keep=draft, value=replacement)
        run_action(session, User.Alice, 'cancel_and_reject_empty_edits', text=original, keep=draft,
                   method='cancel' if cancel_only else '')
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_unsubmitted_edit', which=User.Alice, order=order, direction=direction,
                       missing=replacement)


class TestMessageEditNavigation(unittest.TestCase):
    """Abandon an edit when switching to another established contact."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))

    def test_cancel_message_edit_when_switching_to_another_contact(self) -> None:
        """Retain the original in Bob's chat and send only an explicit normal message to Chuck."""
        original    = 'alice original before switching recipients'
        control     = 'bob switching edit control'
        probe       = 'alice explicit normal message to Chuck after leaving edit'
        draft       = 'Previous conversation draft: café 東京 🙂'
        replacement = 'Unsubmitted switched edit replacement: Grüße 雪 🌍'
        order       = [original, control]

        session = self.session
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Chuck)
        run_action(session, User.Alice, 'save_contact_option', setting='logging', enabled=True)
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.Alice)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for side, text in ((User.Alice, original), (User.Bob, control)):
            run_action(session, side, 'send_message', text=text)
            for endpoint in (User.Alice, User.Bob):
                run_action(session, endpoint, 'check_saved_message', text=text)
        for side, text in ((User.Alice, original), (User.Bob, control)):
            run_action(session, side, 'load_history', method='command', keep=text, order=order)
            run_action(session, side, 'capture_direct_edit', text=text, order=order)
        run_action(session, User.Alice, 'open_edit_with_draft', text=original, keep=draft, value=replacement)
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Chuck)
        run_action(session, User.Alice, 'check_restored_edit_draft', keep=draft)
        # Empty the restored draft through the GUI before the explicit normal send.
        run_action(session, User.Alice, 'send_after_abandoned_edit', text=probe, missing=replacement)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Chuck, MsgDir.Incoming)):
            run_action(session, side, 'check_message_deadline', text=probe, direction=direction, value=0)
            run_action(session, side, 'check_canceled_message_absent', text=replacement, keep=probe)
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_unsubmitted_edit', which=User.Alice, order=order, direction=direction,
                       missing=replacement, count=1 if side == User.Alice else 0)


if __name__ == '__main__':
    unittest.main()
