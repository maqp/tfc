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


PEERS = {User.Alice : User.Bob,
         User.Bob   : User.Alice,
         User.Chuck : User.David,
         User.David : User.Chuck}


class TestLocking(unittest.TestCase):
    """Unlock the same endpoint conversations without changing their saved messages."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and select logged Alice/Bob and Chuck/David chats."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_lock_and_unlock_transmitter_and_receiver(self) -> None:
        """Reject wrong passwords, retain selected identities, and resume messaging after unlock."""
        session = self.session
        saved   = [f'{side} saved before endpoint lock' for side in session.sides]
        probes  = [f'{side} saved after endpoint unlock' for side in session.sides]
        for sender, text in zip(session.sides, saved, strict=True):
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)
        for side, own in zip(session.sides, saved, strict=True):
            with self.subTest(installation=side):
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='endpoint lock log snapshot')
                before: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                   .read_text(encoding='utf-8'))
                run_action(session, side, 'lock_unlock')
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='endpoint lock log snapshot')
                after: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                  .read_text(encoding='utf-8'))
                self.assertEqual(after['tx_log'], before['tx_log'])
                self.assertEqual(after['rx_log'], before['rx_log'])
                order = [text for author, text in zip(session.sides, saved, strict=True)
                         if author in (side, PEERS[side])]
                run_action(session, side, 'load_history', method='button', keep=own, order=order)
        for sender, text in zip(session.sides, probes, strict=True):
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)

        session.restart()
        authors = [*session.sides, *session.sides]
        history = [*saved, *probes]
        for side, own in zip(session.sides, saved, strict=True):
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            order = [text for author, text in zip(authors, history, strict=True)
                     if author in (side, PEERS[side])]
            run_action(session, side, 'load_history', method='command', keep=own, order=order)


if __name__ == '__main__':
    unittest.main()
