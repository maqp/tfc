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


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.Alice, User.David: User.Alice}


class TestContactBlockingCancellation(unittest.TestCase):
    """Keep canceled Settings drafts and dismissed menu actions out of all three programs."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends with their original identities and contact keys."""
        self.session = load_test_users(self)

    def test_cancel_blocking_or_unblocking_without_changing_contact(self) -> None:
        """Cancel both transition directions before committing them and verify unchanged drafts and scheduler state."""
        session = self.session
        for viewer, peer in PEERS.items():
            for method, canceled, committed in (('settings', 'cancel', 'save'), ('menu', 'dismiss', 'apply')):
                for side, recipient in ((viewer, peer), (peer, viewer)):
                    run_action(session, side, 'select_group_contact', which=recipient)
                run_action(session, viewer, 'prepare_search_navigation', keep=f'{viewer} canceled {method} draft café 東京 🙂')
                for enabled, decision in ((True, canceled), (True, committed), (False, canceled), (False, committed)):
                    with self.subTest(viewer=viewer, method=method, blocked=enabled, decision=decision):
                        run_action(session, viewer, 'change_contact_blocking', method=method,
                                   enabled=enabled, value=decision)
                for sender, receiver in ((viewer, peer), (peer, viewer)):
                    text = f'{sender} to {receiver} after {viewer} canceled {method} blocking'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
