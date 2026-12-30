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
from tests.end_to_end.common.statics import User


class TestMigrationNotice(unittest.TestCase):
    """Send notices after migration approval and follow each chat's message policy."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore the hybrid and printed-PSK friendships plus an unselected contact."""
        self.session = load_test_users(self)
        for peer in (User.Bob, User.Chuck, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(self.session, side, 'select_migration_contact', which=target, profile='old')
                run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)

    def check_notice(self,
                     side       : User,
                     peer       : str,
                     count      : int,
                     *,
                     logged     : bool = True,
                     saved_only : bool = False,
                     timer      : int  = 0,
                     ) -> None:
        """Check notice delivery and saved history in the original chat."""
        run_action(self.session, side, 'select_migration_contact', which=peer, profile='old')
        run_action(self.session, side, 'exercise_migration_notice', method='saved' if saved_only else 'check',
                   value=str(count), enabled=logged, keep=str(timer))

    def request_notices(self) -> None:
        """Request one new profile for Bob and David while Chuck remains excluded."""
        run_action(self.session, User.Alice, 'request_profile_migration', peers=[User.Bob, User.David])
        for side in self.session.sides:
            run_action(self.session, side, 'exercise_migration_notice', method='scope')

    def test_cancel_then_retry_sends_the_correct_new_address_notice_only_to_selected_contacts(self) -> None:
        """Cancel, retry, and resend the same destination with distinct notice identities."""
        run_action(self.session, User.Alice, 'open_settings_dialog')
        run_action(self.session, User.Alice, 'edit_bool_setting', setting='auth_create_profile', enabled=True)
        run_action(self.session, User.Alice, 'save_settings_changes')
        run_action(self.session, User.Alice, 'exercise_migration_notice', method='cancel')
        for side in self.session.sides:
            run_action(self.session, side, 'select_migration_contact', which=User.Bob if side == User.Alice else User.Alice, profile='old')
            run_action(self.session, side, 'exercise_migration_notice', method='absent')
        self.request_notices()
        for peer in (User.Bob, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                self.check_notice(side, target, 1)
            run_action(self.session, User.Alice, 'select_migration_contact', which=peer, profile='old')
            run_action(self.session, User.Alice, 'exercise_migration_notice', method='resend')
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                self.check_notice(side, target, 2)
        self.check_notice(User.Chuck, User.Alice, 0)
        run_action(self.session, User.Chuck, 'check_migration_unseen')
        for side in self.session.sides:
            run_action(self.session, side, 'capture_migration_restart')
        self.session.restart()
        for peer in (User.Bob, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                self.check_notice(side, target, 2, saved_only=True)

    def test_migration_notices_follow_sender_and_recipient_logging_choices_independently(self) -> None:
        """Deliver hybrid and PSK notices while each endpoint honors its logging choice."""
        for side, target in ((User.Bob, User.Alice), (User.Alice, User.David)):
            run_action(self.session, side, 'select_migration_contact', which=target, profile='old')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=False)
        self.request_notices()
        for side, target, logged in ((User.Alice, User.Bob, True), (User.Bob, User.Alice, False),
                                     (User.Alice, User.David, False), (User.David, User.Alice, True)):
            self.check_notice(side, target, 1, logged=logged)
        self.check_notice(User.Chuck, User.Alice, 0)
        for side in self.session.sides:
            run_action(self.session, side, 'capture_migration_restart')
        self.session.restart()
        for side, target, logged in ((User.Alice, User.Bob, True), (User.Bob, User.Alice, False),
                                     (User.Alice, User.David, False), (User.David, User.Alice, True)):
            self.check_notice(side, target, 1, logged=logged, saved_only=True)

    def test_a_migration_notice_uses_the_contact_timer_and_disappears_from_live_and_saved_history(self) -> None:
        """Expire Bob's notice after one minute while David's untimed notice remains."""
        run_action(self.session, User.Alice, 'select_migration_contact', which=User.Bob, profile='old')
        run_action(self.session, User.Alice, 'save_self_destruct_timer', value=60)
        self.request_notices()
        for peer in (User.Bob, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                self.check_notice(side, target, 1, timer=60 if peer == User.Bob else 0)
        for side, target in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_migration_contact', which=target, profile='old')
            run_action(self.session, side, 'exercise_migration_notice', method='expired')
        self.check_notice(User.David, User.Alice, 1)
        self.check_notice(User.Chuck, User.Alice, 0)


if __name__ == '__main__':
    unittest.main()
