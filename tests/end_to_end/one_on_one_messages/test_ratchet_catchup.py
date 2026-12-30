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

import os
import unittest

from unittest.mock import patch

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User
from tests.end_to_end.one_on_one_messages.ratchet_catchup_steps import DROP_NEXT_MESSAGE


# A local benchmark of this many iterations takes about three seconds.
CATCHUP_PREVIEW_ITERATIONS = 1_600_000


class TestRatchetCatchup(unittest.TestCase):
    """Recover Alice's incoming ratchet after missing ordinary messages from Bob."""

    def setUp(self) -> None:
        """Start fresh paired endpoints and set Alice's automatic catch-up threshold to one."""
        with patch.dict(os.environ, {'TFC_E2E_RATCHET_CATCHUP': '1'}):
            self.session = self.enterContext(FunctionalitySession(settings=True))
        run_action(self.session, User.Alice, 'open_settings_dialog')
        run_action(self.session, User.Alice, 'edit_numeric_setting', setting='hash_ratchet_max_limit', value=1)
        run_action(self.session, User.Alice, 'save_settings_changes')
        run_action(self.session, User.Alice, 'check_ratchet_limit', value=1)

    def drop_message_from_bob(self, text: str) -> None:
        """Send a real Bob message and wait until Alice has missed its packet."""
        (self.session.shared / DROP_NEXT_MESSAGE).touch()
        run_action(self.session, User.Bob, 'send_message', text=text)
        run_action(self.session, User.Alice, 'wait_for_ratchet_drop')

    def test_accepts_the_limit_and_asks_before_a_larger_jump(self) -> None:
        """Automatically recover one missed message and require confirmation for two."""
        self.drop_message_from_bob('Bob message lost within the limit')
        within_limit = 'Bob message following one lost packet'
        run_action(self.session, User.Bob, 'send_message', text=within_limit)
        run_action(self.session, User.Alice, 'check_message', text=within_limit, direction=MsgDir.Incoming)

        lost = ('Bob first message lost above the limit', 'Bob second message lost above the limit')
        for text in lost:
            self.drop_message_from_bob(text)
        beyond_limit = 'Bob message following two lost packets'
        run_action(self.session, User.Bob, 'send_message', text=beyond_limit)
        run_action(self.session, User.Alice, 'answer_ratchet_prompt', count=2, text=beyond_limit,
                   method='approve', value=CATCHUP_PREVIEW_ITERATIONS)
        run_action(self.session, User.Alice, 'check_message', text=beyond_limit, direction=MsgDir.Incoming)
        for text in ('Bob message lost within the limit', *lost):
            run_action(self.session, User.Alice, 'check_message_absent', text=text)

    def test_cancelling_catchup_drops_the_packet_and_preserves_the_ratchet(self) -> None:
        """Cancel an approved jump and confirm that the next message shows the full gap."""
        lost = ('Bob first message lost before cancellation', 'Bob second message lost before cancellation')
        for text in lost:
            self.drop_message_from_bob(text)
        cancelled = 'Bob message Alice cancels during catch-up'
        run_action(self.session, User.Bob, 'send_message', text=cancelled)
        run_action(self.session, User.Alice, 'answer_ratchet_prompt', count=2, text=cancelled, method='cancel')
        run_action(self.session, User.Alice, 'check_message_absent', text=cancelled)

        recovered = 'Bob message after the cancelled catch-up'
        run_action(self.session, User.Bob, 'send_message', text=recovered)
        run_action(self.session, User.Alice, 'answer_ratchet_prompt', count=3, text=recovered, method='approve')
        run_action(self.session, User.Alice, 'check_message', text=recovered, direction=MsgDir.Incoming)
        for text in (*lost, cancelled):
            run_action(self.session, User.Alice, 'check_message_absent', text=text)


if __name__ == '__main__':
    unittest.main()
