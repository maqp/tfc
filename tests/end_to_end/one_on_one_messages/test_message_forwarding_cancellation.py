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


class TestMessageForwardingCancellation(unittest.TestCase):
    """Keep unsent drafts and reject forwards to contacts outside the masking lock."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice, Bob, and Chuck with their existing contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))

    def test_cancel_forwarding_without_replacing_unsent_message(self) -> None:
        """Discard ready forwarding choices via Cancel, Escape, another contact, and another profile."""
        session = self.session
        run_action(session, User.Alice, 'create_extra_profile')
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'prepare_settings_contact')
            self.enable_logging(session, side)
        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            self.enable_logging(session, side)
        for method in ('button', 'escape', 'contact', 'profile'):
            with self.subTest(cancel=method):
                original = f'alice canceled forwarding source via {method}'
                draft    = f'Previous unsent {method} draft: café 東京 🙂'
                peer     = User.Chuck if method in ('contact', 'profile') else User.Bob
                run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
                self.prepare_source(session, original)
                run_action(session, User.Alice, 'open_forwarding', text=original, keep=draft)
                run_action(session, User.Alice, 'cancel_forwarding', text=original, profile='main', which=peer,
                           method=method)
                for side in session.sides:
                    run_action(session, side, 'check_forwarding_unsent')

                # Deliver only the preserved draft to drain traffic before the final negative-copy checks.
                run_action(session, User.Alice, 'prepare_settings_contact')
                run_action(session, User.Alice, 'select_self_destruct_contact', which=peer)
                run_action(session, User.Alice, 'send_preserved_forwarding_draft', profile='main', which=peer, keep=draft)
                for side, direction in ((User.Alice, MsgDir.Outgoing), (peer, MsgDir.Incoming)):
                    run_action(session, side, 'check_message', text=draft, direction=direction)
                    run_action(session, side, 'check_saved_message', text=draft)
                for side in session.sides:
                    run_action(session, side, 'check_canceled_forward_copy_absent', text=original)
                run_action(session, User.Alice, 'check_forward_source')

    def test_refuse_forwarding_while_traffic_masking_is_enabled(self) -> None:
        """Reject the locked destination without sending, then recover after disabling masking."""
        original = 'alice original before masking forwarding rejection'
        control  = 'alice logged probe after masking forwarding rejection'

        session = self.session
        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice), (User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            self.enable_logging(session, side)
        run_action(session, User.Alice, 'select_self_destruct_contact', which=User.Bob)
        run_action(session, User.Alice, 'send_message', text=original)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=original)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        run_action(session, User.Alice, 'prepare_settings_contact')
        self.capture_source_baseline(session, original)
        run_action(session, User.Alice, 'open_forwarding', text=original, keep='Prior unavailable-destination draft')
        run_action(session, User.Alice, 'check_unavailable_forwarding', text=original, profile='main', which=User.Chuck,
                   setting='masking')
        self.check_rejected_forwarding(session, original, control)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=False)
        run_action(session, User.Alice, 'prepare_settings_contact')
        self.capture_source_baseline(session, original)
        self.confirm_forward(session, original, User.Chuck)
        for side, peer, direction in ((User.Alice, User.Chuck, MsgDir.Outgoing), (User.Chuck, User.Alice, MsgDir.Incoming)):
            run_action(session, side, 'check_forwarded_delivery', profile='main', which=peer, text=original,
                       direction=direction, count=1)
        run_action(session, User.Bob, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'check_forward_source')

    @staticmethod
    def check_rejected_forwarding(
            session  : FunctionalitySession,
            original : str,
            control  : str,
            ) -> None:
        """Drain the normal route with a logged probe before rejecting any late forward."""
        for side in session.sides:
            run_action(session, side, 'check_forwarding_unsent')
        run_action(session, User.Alice, 'prepare_settings_contact')
        run_action(session, User.Alice, 'send_message', text=control)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=control)
        for side in session.sides:
            run_action(session, side, 'check_canceled_forward_copy_absent', text=original)
        run_action(session, User.Alice, 'check_forward_source')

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
