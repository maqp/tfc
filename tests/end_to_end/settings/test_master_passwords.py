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

from src.common.statics import DataDir, DBName
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.David, User.David: User.Chuck}


class TestMasterPasswords(unittest.TestCase):
    """Rekey both endpoints and reopen the same saved identities and messages with the new passwords."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable saved messages on two independent direct chats."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_correct_oversized_master_passwords_and_log_in_after_restart(self) -> None:
        """Reject oversized edits and old passwords, retaining reencrypted logs and all friendships."""
        session = self.session
        saved   = [f'{side} saved before master password change' for side in session.sides]
        for sender, text in zip(session.sides, saved, strict=True):
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)

        for side in session.sides:
            with self.subTest(installation=side):
                run_action(session, side, 'lock_unlock')
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='password rekey snapshot')
                before: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                   .read_text(encoding='utf-8'))
                paths = {endpoint: session.working_dirs[side] / DataDir.USER_DATA
                         / f'{endpoint}_{DBName.MESSAGE_LOG}' for endpoint in ('tx', 'rx')}
                ciphertext = {endpoint: path.read_bytes() for endpoint, path in paths.items()}
                for endpoint in ('transmitter', 'receiver'):
                    run_action(session, side, 'change_master_password', which=endpoint, method='oversized-pastes')
                run_action(session, side, 'lock_unlock', method='new')
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='password rekey snapshot')
                after: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                  .read_text(encoding='utf-8'))
                for key in ('tx_messages', 'rx_messages', 'tx_log', 'rx_log'):
                    self.assertEqual(after[key], before[key])
                for endpoint, path in paths.items():
                    rekeyed = path.read_bytes()
                    self.assertNotEqual(rekeyed, ciphertext[endpoint])
                    self.assertEqual(len(rekeyed), len(ciphertext[endpoint]))

        session.restart(password_changed=True)
        for side, own in zip(session.sides, saved, strict=True):
            run_action(session, side, 'lock_unlock', method='new')
            run_action(session, side, 'select_group_contact', which=PEERS[side])
            order = [text for author, text in zip(session.sides, saved, strict=True)
                     if author in (side, PEERS[side])]
            run_action(session, side, 'load_history', method='command', keep=own, order=order)
            run_action(session, side, 'export_history', keep=own, order=order)

        # Hybrid, file-PSK, and printed-PSK friendships must all retain working keys after rekeying.
        for sender in session.sides:
            for recipient in session.sides:
                if sender == recipient:
                    continue
                text = f'{sender} to {recipient} after master password restart'
                run_action(session, sender, 'select_group_contact', which=recipient)
                run_action(session, recipient, 'select_group_contact', which=sender)
                run_action(session, sender, 'send_message', text=text)
                run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


class TestEmptyMasterPassword(unittest.TestCase):
    """Register with an empty master password in an isolated installation."""

    def test_confirming_an_empty_password_lets_me_unlock_without_typing(self) -> None:
        """Decline the warning first, then approve and reopen both endpoints with blank passwords."""
        session = self.enterContext(FunctionalitySession((User.Alice,), initial_setup=True))
        run_action(session, User.Alice, 'register_with_empty_password')
        session.restart()


if __name__ == '__main__':
    unittest.main()
