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


class TestContactKeyReplacement(unittest.TestCase):
    """Replace hybrid and PSK keys while retaining the original Main friendship."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and create this test's separate Private friendship."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'create_profile_from_contact')
        run_action(session, User.Bob, 'create_bob_profile')
        alice_id = session.send(User.Alice, 'start_dedicated_contact')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for side in session.sides:
            run_action(session, side, 'select_history_contact', which='private')
            run_action(session, side, 'edit_recipient_policies', method='save',
                       whisper=side == User.Bob, expiry=side == User.Alice, deletion=side == User.Bob)

    def test_replace_hybrid_and_pre_shared_contact_keys(self) -> None:
        """Replace both directions, retain recipient choices, and decrypt fresh messages and exact files."""
        session = self.session
        for phase, action in (('hybrid replacement', 'start_new_hybrid_exchange'),
                              ('PSK conversion', 'start_new_psk_exchange'),
                              ('PSK replacement', 'start_new_psk_exchange')):
            with self.subTest(phase=phase):
                for side in session.sides:
                    run_action(session, side, 'select_history_contact', which='private')
                    run_action(session, side, 'capture_contact_keys')
                    (session.shared / f'{side}.dedicated_complete.json').unlink(missing_ok=True)
                    (session.shared / f'{side}.psk.json').unlink(missing_ok=True)
                    if action == 'start_new_hybrid_exchange':
                        current  = session.shared / f'{side}.dedicated_fingerprint.json'
                        previous = session.shared / f'{side}.old_dedicated_fingerprint.json'
                        previous.write_bytes(current.read_bytes())
                        current.unlink()

                alice_id = session.send(User.Alice, action)
                bob_id   = session.send(User.Bob, action)
                session.wait_result(User.Alice, alice_id)
                session.wait_result(User.Bob, bob_id)

                for side in session.sides:
                    run_action(session, side, 'select_history_contact', which='private')
                    run_action(session, side, 'check_contact_keys', method='fresh')
                    run_action(session, side, 'check_recipient_policies',
                               whisper=side == User.Bob, expiry=side == User.Alice, deletion=side == User.Bob)
                    run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                    run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} to {recipient} after {phase}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
                    for side in session.sides:
                        run_action(session, side, 'check_saved_message', text=text)
                    file_name = f'{sender}-{phase.replace(" ", "-")}.bin'
                    run_action(session, recipient, 'watch_incoming_file')
                    run_action(session, sender, 'send_file', file_name=file_name)
                    run_action(session, recipient, 'check_file', file_name=file_name)

                for side in session.sides:
                    run_action(session, side, 'select_history_contact', which='main')
                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} Main contact still works after Private {phase}'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
