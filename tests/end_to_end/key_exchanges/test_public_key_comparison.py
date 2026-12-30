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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestPublicKeyComparison(unittest.TestCase):
    """Follow manual key edits on Relay and complete each exchange with real encrypted messages."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends and give both an independent Work profile."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'create_navigation_profile', text='Work')

    def exchange_keys_and_chat(self, scenario: str) -> None:
        """Exercise both key-exchange roles, match fingerprints, and retain the original friendship."""
        session = self.session

        alice = session.send(User.Alice, 'add_peer_contact', profile='main', which=User.Bob, method='work', value=scenario)
        bob   = session.send(User.Bob, 'add_peer_contact', profile='work', which=User.Alice, value=scenario)
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        for profile, method in (('work', 'work'), ('main', '')):
            run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Bob, method=method)
            run_action(session, User.Bob, 'select_navigation_contact', profile=profile, which=User.Alice)
            for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                text = f'{sender} can still chat using {profile} after {scenario}'
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_relay_follows_typing_inserting_deleting_pasting_and_rapid_corrections_in_early_key_chunks(self) -> None:
        """Keep later chunks in place and retain the same key when switching Base58 and Base32."""
        self.exchange_keys_and_chat('comparison-edits')

    def test_sync_repairs_a_lost_key_edit_and_clear_removes_the_comparison(self) -> None:
        """Show stale feedback after a dropped draft, repair it with Sync, and clear only after confirmation."""
        self.exchange_keys_and_chat('comparison-recovery')

    def test_a_malformed_or_low_order_public_key_cannot_complete_the_exchange(self) -> None:
        """Reject bad checksums and checksum-valid low-order keys, then recover with the authentic key."""
        self.exchange_keys_and_chat('comparison-invalid')

    def test_reopening_a_key_exchange_restores_its_draft_without_old_edits_affecting_another_profile(self) -> None:
        """Switch profiles during entry and require the pending contact's original key and Relay feedback."""
        self.exchange_keys_and_chat('comparison-reopen')

    def test_correct_oversized_public_keys_and_receiver_codes_then_chat(self) -> None:
        """Keep the current drafts and finish the exchange only after entering the exact key and codes."""
        self.exchange_keys_and_chat('comparison-oversized')


if __name__ == '__main__':
    unittest.main()
