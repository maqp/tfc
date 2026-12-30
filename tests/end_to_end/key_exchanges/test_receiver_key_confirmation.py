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


class TestReceiverKeyConfirmation(unittest.TestCase):
    """Require Receiver confirmation for a new route alongside an established friendship."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob and give Alice a fresh profile for pending keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        run_action(self.session, User.Alice, 'create_navigation_profile', text='Work')

    def test_reopening_a_confirmed_pending_contact_returns_to_public_key_entry(self) -> None:
        """Reject incorrect Receiver codes and resume entry after closing the confirmed contact."""
        session  = self.session
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob,
                                value='reopen-before-entering-public-key')
        bob_id = session.send(User.Bob, 'add_peer_contact', profile='main', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for side in (User.Alice, User.Bob):
            self.assertTrue((session.shared / f'{side}.pending_contact_confirmed.json').exists(),
                            f'{side} did not complete Pending Contact Delivery')
        for profile in ('work', 'main'):
            with self.subTest(alice_profile=profile):
                run_action(session, User.Alice, 'select_navigation_contact', profile=profile, which=User.Bob)
                run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice,
                           method='work' if profile == 'work' else '')
                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} confirmed Alice {profile} keys'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_add_contact_recovers_both_missed_receiver_deliveries_and_opens_messaging(self) -> None:
        """Confirm the automatically retried contact and keys, then chat in Work."""
        session = self.session
        for delivery in ('pending-contact', 'hybrid-keys'):
            run_action(session, User.Alice, 'miss_first_confirmation_delivery', method=delivery)
        alice = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob)
        bob   = session.send(User.Bob, 'add_peer_contact', profile='main', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        run_action(session, User.Alice, 'check_confirmation_retries_stopped')
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can chat after both Receiver retries'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, recipient, 'check_message', direction=MsgDir.Incoming, text=text)

    def test_returning_to_work_requires_a_new_receiver_code_before_messaging(self) -> None:
        """Authenticate Add Contact, resume Work, and retry a failed key delivery before messaging."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='auth_create_profile', enabled=False)
        run_action(session, User.Alice, 'save_settings_changes')
        run_action(session, User.Alice, 'reject_unauthenticated_key_exchange')
        alice_id = session.send(User.Alice, 'add_peer_contact', profile='work', which=User.Bob,
                                value='switch-before-confirming-keys')
        bob_id   = session.send(User.Bob, 'add_peer_contact', profile='main', which=User.Alice, method='work')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

        session.restart()
        for profile in ('work', 'main'):
            with self.subTest(alice_profile=profile):
                run_action(session, User.Alice, 'select_navigation_contact', profile=profile, which=User.Bob)
                run_action(session, User.Bob, 'select_navigation_contact', profile='main', which=User.Alice,
                           method='work' if profile == 'work' else '')
                if profile == 'work':
                    for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                        run_action(session, side, 'inspect_contact_fingerprints', method='button')
                        original_path = session.shared / f'{side}.{peer}_fingerprint.json'
                        restored_path = session.shared / f'{side}.contact_fingerprints_{peer}.json'

                        original = json.loads(original_path.read_text(encoding='utf-8'))
                        restored = json.loads(restored_path.read_text(encoding='utf-8'))
                        self.assertEqual({field: restored[field] for field in original}, original)
                for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    text = f'{sender} uses the {profile} conversation after resuming key exchange'
                    run_action(session, sender, 'send_message', text=text)
                    run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
