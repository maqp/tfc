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


class TestForwardingEligibility(unittest.TestCase):
    """Reject unavailable Private destinations while keeping Main friendships usable."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and create disposable profiles for destination restrictions."""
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
        for profile in ('private', 'main'):
            for side in session.sides:
                run_action(session, side, 'select_history_contact', which=profile)
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(session, side, 'check_edit_logging', enabled=True)

    def test_refuse_forwarding_to_blocked_or_removed_contacts_or_before_key_exchange(self) -> None:
        """Reject blocked, deleted, unfinished hybrid, and unimported PSK destinations without writes."""
        session = self.session
        for restriction in ('blocked', 'deleted', 'hybrid', 'psk'):
            with self.subTest(destination=restriction):
                if restriction == 'blocked':
                    run_action(session, User.Alice, 'set_forwarding_contact_blocked',
                               profile='private', which=User.Bob, enabled=True)
                elif restriction == 'deleted':
                    run_action(session, User.Alice, 'remove_forwarding_destination',
                               profile='private', which=User.Bob, method='gui')
                else:
                    run_action(session, User.Alice, 'create_pending_forwarding_contact',
                               profile='private', which=User.Bob, method=restriction)
                for side in session.sides:
                    run_action(session, side, 'select_history_contact', which='main')
                original = f'alice Main source before {restriction} Private forwarding rejection'
                control  = f'alice Main probe after {restriction} Private forwarding rejection'
                run_action(session, User.Alice, 'send_message', text=original)
                for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                    run_action(session, side, 'check_saved_message', text=original)
                    run_action(session, side, 'capture_forwarding_baseline', profile='main', which=peer,
                               text=original, direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                run_action(session, User.Alice, 'open_forwarding', text=original, keep='Prior unavailable-destination draft')
                run_action(session, User.Alice, 'check_unavailable_forwarding', text=original,
                           profile='private', which=User.Bob, setting=restriction)
                for side in session.sides:
                    run_action(session, side, 'check_forwarding_unsent')
                run_action(session, User.Alice, 'send_message', text=control)
                for side in session.sides:
                    run_action(session, side, 'check_saved_message', text=control)
                    run_action(session, side, 'check_canceled_forward_copy_absent', text=original)
                run_action(session, User.Alice, 'check_forward_source')

                if restriction == 'blocked':
                    run_action(session, User.Alice, 'set_forwarding_contact_blocked',
                               profile='private', which=User.Bob, enabled=False)
                    run_action(session, User.Alice, 'select_history_contact', which='main')
                    for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                        run_action(session, side, 'capture_forwarding_baseline', profile='main', which=peer,
                                   text=original, direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                    run_action(session, User.Alice, 'open_forwarding', text=original, keep='Restored destination draft')
                    run_action(session, User.Alice, 'choose_forwarding_destination', text=original,
                               profile='private', which=User.Bob)
                    for side in session.sides:
                        run_action(session, side, 'check_forwarding_unsent')
                    run_action(session, User.Alice, 'send_forwarded_draft', text=original, profile='private', which=User.Bob)
                    run_action(session, User.Bob, 'select_history_contact', which='private')
                    for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                        run_action(session, side, 'check_forwarded_delivery', profile='private', which=peer,
                                   text=original, direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=1)
                    run_action(session, User.Alice, 'select_history_contact', which='main')
                    run_action(session, User.Alice, 'check_forward_source')
                elif restriction in ('hybrid', 'psk'):
                    run_action(session, User.Alice, 'remove_forwarding_destination',
                               profile='private', which=User.Bob, method='gui')
        for side in session.sides:
            run_action(session, side, 'select_history_contact', which='main')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} original Main friendship after Private forwarding restrictions'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
