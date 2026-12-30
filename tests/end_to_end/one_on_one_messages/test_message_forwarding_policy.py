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


class TestMessageForwardingPolicy(unittest.TestCase):
    """Apply destination timers and logging policies to fresh forwarded copies."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice, Bob, and Chuck with their existing contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))

    def test_forward_message_using_receiving_contacts_self_destructing_message_timer(self) -> None:
        """Copy only the current edit and expire its new identity before the source."""
        original = 'alice long-lived original before forwarding edit'
        edited   = 'alice current forwarding edit: café 東京 🙂\nSecond line after editing'

        session = self.session
        self.prepare_forwarding_policy_contacts(session)
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Chuck)
        run_action(session, User.Alice, 'save_self_destruct_timer', value=60)
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
        run_action(session, User.Alice, 'save_self_destruct_timer', value=300)
        self.prepare_source(session, original)
        run_action(session, User.Alice, 'edit_message', text=original, keep=edited)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=edited)
        self.capture_source_baseline(session, edited)
        self.confirm_forward(session, edited, User.Chuck)
        for side, peer, direction in ((User.Alice, User.Chuck, MsgDir.Outgoing), (User.Chuck, User.Alice, MsgDir.Incoming)):
            run_action(session, side, 'check_forwarding_destination_policy', profile='main', which=peer, text=edited,
                       direction=direction, value=60, enabled=True)
            run_action(session, side, 'check_forwarding_history', count=1)
        run_action(session, User.Alice, 'check_forward_source')
        source = json.loads((session.shared / 'alice.forward_source.json').read_text(encoding='utf-8'))
        copy   = json.loads((session.shared / 'alice.forward_copy.json').read_text(encoding='utf-8'))
        self.assertLess(int(copy['delete_at']), int(source['delete_at']))
        for side in session.sides:
            run_action(session, side, 'wait_forwarding_message_expired', method='copy')
        run_action(session, User.Alice, 'check_forward_source')

    def test_forward_message_to_contact_with_timer_and_logging_turned_off(self) -> None:
        """Keep an unlogged normal copy after its logged timed source expires."""
        original = 'alice timed source forwarded to an untimed unlogged destination'

        session = self.session
        self.prepare_forwarding_policy_contacts(session)
        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=False)
            run_action(session, side, 'check_edit_logging', enabled=False)
            run_action(session, side, 'check_self_destruct_timer', value=0)
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
        run_action(session, User.Alice, 'save_self_destruct_timer', value=60)
        self.prepare_source(session, original)
        run_action(session, User.Alice, 'save_self_destruct_timer', value=0)
        self.capture_source_baseline(session, original)
        self.confirm_forward(session, original, User.Chuck)
        for side, peer, direction in ((User.Alice, User.Chuck, MsgDir.Outgoing), (User.Chuck, User.Alice, MsgDir.Incoming)):
            run_action(session, side, 'check_forwarding_destination_policy', profile='main', which=peer, text=original,
                       direction=direction, value=0, enabled=False)
        run_action(session, User.Alice, 'check_forward_source')
        for side in session.sides:
            run_action(session, side, 'wait_forwarding_message_expired', method='source')
        for side, peer, direction in ((User.Alice, User.Chuck, MsgDir.Outgoing), (User.Chuck, User.Alice, MsgDir.Incoming)):
            run_action(session, side, 'check_forwarding_destination_policy', profile='main', which=peer, text=original,
                       direction=direction, value=0, enabled=False)

    def prepare_forwarding_policy_contacts(self, session: FunctionalitySession) -> None:
        """Synchronize logging for saved friends and send an untimed control."""
        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice), (User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            self.enable_logging(session, side)
        run_action(session, User.Alice, 'send_message', text='alice untimed forwarding policy control')
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text='alice untimed forwarding policy control')

    def prepare_source(
            self,
            session  : FunctionalitySession,
            original : str,
            ) -> None:
        """Deliver the original to Main Bob and pin every installation before opening Forward."""
        run_action(session, User.Alice, 'send_message', text=original)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=original)
        self.capture_source_baseline(session, original)

    @staticmethod
    def capture_source_baseline(
            session  : FunctionalitySession,
            original : str,
            ) -> None:
        """Pin source delivery after each actual destination-policy change has completed."""
        for side in session.sides:
            run_action(session, side, 'capture_forwarding_baseline', profile='main', text=original,
                       which=User.Bob if side == User.Alice else User.Alice,
                       direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, count=0 if side == User.Chuck else 1)

    @staticmethod
    def confirm_forward(
            session     : FunctionalitySession,
            original    : str,
            destination : str,
            *,
            profile     : str = 'main',
            ) -> None:
        """Replace a previous draft, prove no messages were sent, then explicitly click Send."""
        run_action(session, User.Alice, 'open_forwarding', text=original, keep='Previous unsent forwarding draft')
        run_action(session, User.Alice, 'choose_forwarding_destination', text=original, profile=profile, which=destination)
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'send_forwarded_draft', text=original, profile=profile, which=destination)

    @staticmethod
    def enable_logging(
            session : FunctionalitySession,
            side    : User,
            ) -> None:
        """Wait for both endpoint policies before taking physical-log snapshots."""
        run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, side, 'check_edit_logging', enabled=True)


if __name__ == '__main__':
    unittest.main()
