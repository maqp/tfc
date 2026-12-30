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
from tests.end_to_end.settings.database_padding_steps import CAPACITIES


class TestDatabasePadding(unittest.TestCase):
    """Resize the user's saved databases in hundreds without losing existing conversations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two existing friends and their original three-hundred-slot databases."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def padding_step(self,
                     method : str,
                     *,
                     text   : str = '',
                     ) -> None:
        """Run one live capacity-editor or data-preservation check."""
        run_action(self.session, User.Alice, 'exercise_database_padding', method=method, text=text)

    def check_capacities(self, capacities: dict[str, int]) -> None:
        """Reopen the editors and wait for each owning Receiver value."""
        run_action(self.session, User.Alice, 'open_settings_dialog')
        for setting, value in capacities.items():
            run_action(self.session, User.Alice, 'check_numeric_setting', setting=setting, value=value)
            run_action(self.session, User.Alice, 'check_setting_owner', which='receiver', setting=setting, value=value)
        run_action(self.session, User.Alice, 'close_settings_dialog')

    def send_direct_messages(self, phase: str) -> None:
        """Prove existing keys still deliver fresh messages in both directions."""
        for side in self.session.sides:
            run_action(self.session, side, 'select_history_contact', which='main')
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can still chat {phase} in {self._testMethodName}'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_capacity_arrows_move_by_a_hundred_and_cancel_keeps_my_saved_limits(self) -> None:
        """Check all upper bounds and stepping, then discard a mixed capacity draft."""
        run_action(self.session, User.Alice, 'open_settings_dialog')
        self.padding_step('controls')
        for setting in CAPACITIES:
            run_action(self.session, User.Alice, 'edit_numeric_setting', setting=setting, value=100)
        run_action(self.session, User.Alice, 'close_settings_dialog')
        original = dict.fromkeys(CAPACITIES, 300)
        self.check_capacities(original)
        self.session.restart()
        self.check_capacities(original)
        self.send_direct_messages('after canceling resized databases')

    def test_values_between_hundreds_are_rejected_without_saving_other_changes(self) -> None:
        """Reject the old tens rule and values between adjacent hundred-slot capacities."""
        for setting in CAPACITIES:
            for value in (101, 110, 199):
                with self.subTest(setting=setting, value=value):
                    run_action(self.session, User.Alice, 'open_settings_dialog')
                    run_action(self.session, User.Alice, 'edit_bool_setting',
                               setting='show_notifications_by_default', enabled=False)
                    run_action(self.session, User.Alice, 'edit_numeric_setting', setting=setting, value=value)
                    self.padding_step('reject')
                    run_action(self.session, User.Alice, 'close_settings_dialog')
        self.session.restart()
        self.check_capacities(dict.fromkeys(CAPACITIES, 300))
        run_action(self.session, User.Alice, 'open_settings_dialog')
        run_action(self.session, User.Alice, 'check_bool_setting', setting='show_notifications_by_default', enabled=True)
        run_action(self.session, User.Alice, 'close_settings_dialog')
        self.send_direct_messages('after rejecting invalid capacities')

    def test_source_settings_offers_require_resends_without_the_old_networked_computer_bypass(self) -> None:
        """Keep Require resends visible in Source Settings after removing the bypass control."""
        run_action(self.session, User.Alice, 'open_settings_dialog')
        self.padding_step('resend-options')
        run_action(self.session, User.Alice, 'close_settings_dialog')

    def test_shrinking_and_growing_databases_keeps_my_contacts_keys_and_group_after_restart(self) -> None:
        """Save new limits and retain both populated profiles and their direct and group chats."""
        run_action(self.session, User.Alice, 'create_profile_from_contact')
        run_action(self.session, User.Bob, 'create_bob_profile')
        alice_exchange = self.session.send(User.Alice, 'start_dedicated_contact')
        bob_exchange   = self.session.send(User.Bob, 'start_dedicated_contact')
        self.session.wait_result(User.Alice, alice_exchange)
        self.session.wait_result(User.Bob, bob_exchange)
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        run_action(self.session, User.Alice, 'create_group')
        run_action(self.session, User.Bob, 'join_group')
        self.padding_step('snapshot')
        # Group storage grows with both limits, so reach their maxima in separate saves.
        for slots, members in ((100, 100), (4_000, 100), (200, 200), (200, 4_000)):
            with self.subTest(slots=slots, group_members=members):
                capacities = dict.fromkeys(CAPACITIES, slots)
                capacities['max_number_of_group_members'] = members
                run_action(self.session, User.Alice, 'open_settings_dialog')
                for setting, capacity in capacities.items():
                    run_action(self.session, User.Alice, 'edit_numeric_setting', setting=setting, value=capacity)
                run_action(self.session, User.Alice, 'save_settings_changes')
                self.check_capacities(capacities)
                self.padding_step('check-snapshot')
                self.session.restart()
                self.check_capacities(capacities)
                self.padding_step('check-snapshot')
                for side in self.session.sides:
                    run_action(self.session, side, 'select_history_contact', which='private')
                limits = f'{slots} slots and {members} members per group'
                text   = f'Private chat still works after resizing to {limits}'
                run_action(self.session, User.Alice, 'send_message', text=text)
                run_action(self.session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
                self.send_direct_messages(f'after resizing to {limits}')
                for side in self.session.sides:
                    run_action(self.session, side, 'select_group')
                text = f'Friends still receive messages after resizing to {limits}'
                run_action(self.session, User.Alice, 'send_group_message', text=text)
                run_action(self.session, User.Bob, 'check_group_message', text=text, direction=MsgDir.Incoming)

    def check_occupied_capacity(self,
                                kind    : str,
                                setting : str,
                                ) -> None:
        """Fill real stored records and require an occupancy error before any capacity change."""
        self.padding_step(kind)
        run_action(self.session, User.Alice, 'open_settings_dialog')
        run_action(self.session, User.Alice, 'edit_numeric_setting', setting=setting, value=100)
        self.padding_step('reject', text='lower than')
        run_action(self.session, User.Alice, 'close_settings_dialog')
        self.send_direct_messages('after refusing to remove occupied database slots')

    def test_i_cannot_lower_the_contact_limit_below_the_contacts_i_already_have(self) -> None:
        """Retain 101 actual contacts when the requested capacity is only 100."""
        self.check_occupied_capacity('contacts', 'max_number_of_contacts')

    def test_i_cannot_lower_the_group_limit_below_the_groups_i_already_have(self) -> None:
        """Retain 101 actual groups when the requested capacity is only 100."""
        self.check_occupied_capacity('groups', 'max_number_of_groups')

    def test_i_cannot_lower_the_member_limit_below_the_members_of_my_largest_group(self) -> None:
        """Retain a real 101-member group when the requested capacity is only 100."""
        self.check_occupied_capacity('members', 'max_number_of_group_members')

    def test_i_cannot_lower_the_profile_limit_below_the_profiles_i_already_have(self) -> None:
        """Retain 101 actual profiles when the requested capacity is only 100."""
        self.check_occupied_capacity('profiles', 'max_number_of_profiles')


if __name__ == '__main__':
    unittest.main()
