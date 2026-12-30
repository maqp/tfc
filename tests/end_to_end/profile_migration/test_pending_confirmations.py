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
from tests.end_to_end.common.profile_migration import exchange_messages
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


class TestPendingConfirmations(unittest.TestCase):
    """Keep an account change and a profile move tied to their original destinations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Start moving Bob to Migrated while an alternative Work profile also exists."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        run_action(self.session, User.Alice, 'create_navigation_profile', text='Work')
        run_action(self.session, User.Alice, 'request_profile_migration', peers=[User.Bob])
        run_action(self.session, User.Bob, 'select_migration_contact', which=User.Alice, profile='old')
        run_action(self.session, User.Bob, 'check_migration_request')

    def test_retrying_a_pending_profile_migration_keeps_its_original_destination(self) -> None:
        """Resend after reopening, reject Work, and finish moving the conversation to Migrated."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()

        for destination in ('Migrated', 'Work'):
            run_action(session, User.Alice, 'retry_profile_migration', which=User.Bob, peers=[User.Bob], method=destination)
            run_action(session, User.Bob, 'select_migration_contact', which=User.Alice, profile='old')
            run_action(session, User.Bob, 'check_migration_request')
        run_action(session, User.Bob, 'accept_migration_address')
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='old')
        run_action(session, User.Alice, 'complete_profile_migration')
        exchange_messages(session, User.Alice, User.Bob, 'after retrying the same destination', migrated=True)

    def test_change_address_and_complete_migration_recover_missed_receiver_deliveries(self) -> None:
        """Use the retried Receiver codes to finish the account change, move the chat, and exchange messages."""
        session = self.session
        run_action(session, User.Bob, 'miss_first_confirmation_delivery', method='address-change')
        run_action(session, User.Bob, 'accept_migration_address')
        run_action(session, User.Bob, 'check_confirmation_retries_stopped')

        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='old')
        run_action(session, User.Alice, 'miss_first_confirmation_delivery', method='migration')
        run_action(session, User.Alice, 'complete_profile_migration')
        run_action(session, User.Alice, 'check_confirmation_retries_stopped')
        exchange_messages(session, User.Alice, User.Bob, 'after both Receiver delivery retries', migrated=True)

    def test_reopening_change_address_keeps_the_first_address_available_for_confirmation(self) -> None:
        """Decline a different account while Receiver confirmation is pending, then finish the original change."""
        session = self.session
        run_action(session, User.Bob, 'accept_migration_address', method='retry-address-change')
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='old')
        run_action(session, User.Alice, 'complete_profile_migration')
        exchange_messages(session, User.Alice, User.Bob, 'after confirming the first address change', migrated=True)

    def test_correct_an_oversized_address_and_confirmation_codes_then_chat_after_moving_profiles(self) -> None:
        """Keep existing drafts and complete the account change and profile move with exact inputs."""
        session = self.session
        run_action(session, User.Bob, 'accept_migration_address', method='oversized-pastes')
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='old')
        run_action(session, User.Alice, 'complete_profile_migration', method='oversized-pastes')
        exchange_messages(session, User.Alice, User.Bob, 'after correcting the address and codes', migrated=True)

    def test_closing_migration_requests_and_responses_keeps_them_closed_after_reopening(self) -> None:
        """Dismiss the request, then resend and dismiss its response across separate restarts."""
        session = self.session
        run_action(session, User.Bob, 'close_migration_card', method='request')
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        exchange_messages(session, User.Alice, User.Bob, 'after closing the Migration Request')
        run_action(session, User.Bob, 'check_migration_cards_closed')

        run_action(session, User.Alice, 'retry_profile_migration', which=User.Bob, peers=[User.Bob], method='Migrated')
        run_action(session, User.Bob, 'select_migration_contact', which=User.Alice, profile='old')
        run_action(session, User.Bob, 'accept_migration_address')
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='old')
        run_action(session, User.Alice, 'check_migration_response')
        run_action(session, User.Alice, 'close_migration_card', method='response')
        for side in session.sides:
            run_action(session, side, 'capture_migration_restart')
        session.restart()
        for side in session.sides:
            run_action(session, side, 'check_migration_cards_closed')

    def test_changing_to_the_wrong_profile_leaves_the_intended_move_pending(self) -> None:
        """Keep the move to Migrated pending when Bob confirms a change to Work."""
        session = self.session
        run_action(session, User.Bob, 'accept_migration_address', method='work-profile')
        run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='old')
        run_action(session, User.Alice, 'check_migration_cards_closed', method='work-profile')


if __name__ == '__main__':
    unittest.main()
