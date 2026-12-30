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


class TestLocalKeyReplacement(unittest.TestCase):
    """Replace each local key while retaining all six established friendships."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable saved history on two independent chats."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_replace_local_key_and_continue_messaging(self) -> None:
        """Reject obsolete keys, exchange new traffic, and reopen the same saved histories."""
        session = self.session
        saved   = [f'{side} saved before local key replacement' for side in session.sides]
        for sender, text in zip(session.sides, saved, strict=True):
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)

        for side in session.sides:
            with self.subTest(installation=side):
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='local key log snapshot')
                before: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                   .read_text(encoding='utf-8'))
                run_action(session, side, 'replace_local_key', password_changed=False)
                run_action(session, side, 'show_system_log')
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='local key log snapshot')
                after: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                  .read_text(encoding='utf-8'))
                self.assertEqual(after['tx_log'], before['tx_log'])
                self.assertEqual(after['rx_log'], before['rx_log'])

        # Exercise hybrid, file-PSK, and printed-PSK friendships with the replacement local keys.
        for sender in session.sides:
            for recipient in session.sides:
                if sender == recipient:
                    continue
                text = f'{sender} to {recipient} after local key replacement'
                run_action(session, sender, 'select_group_contact', which=recipient)
                run_action(session, recipient, 'select_group_contact', which=sender)
                run_action(session, sender, 'send_message', text=text)
                run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
                if recipient == PEERS[sender]:
                    for viewer in (sender, recipient):
                        run_action(session, viewer, 'check_saved_message', text=text)

        session.restart()
        for side, own in zip(session.sides, saved, strict=True):
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            order = [text for author, text in zip(session.sides, saved, strict=True)
                     if author in (side, PEERS[side])]
            order.extend(f'{author} to {PEERS[author]} after local key replacement'
                         for author in session.sides if author in (side, PEERS[side]))
            run_action(session, side, 'load_history', method='command', keep=own, order=order)
            text = f'{side} fresh message after replacement key restart'
            run_action(session, side, 'send_message', text=text)
            run_action(session, PEERS[side], 'select_group_contact', which=side)
            run_action(session, PEERS[side], 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
