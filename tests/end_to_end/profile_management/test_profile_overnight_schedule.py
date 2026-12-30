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

from tests.end_to_end.common.blocking_checks import deliver_file, wait_for_profile_route
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestProfileOvernightSchedule(unittest.TestCase):
    """Apply a Helsinki overnight schedule without taking a sibling profile offline."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Set up Alice and Bob's Main and Private chats through the app."""
        self.session = self.enterContext(FunctionalitySession(group=True, settings=True))
        session      = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'create_profile_from_contact')
        run_action(session, User.Bob, 'create_bob_profile')
        alice_id = session.send(User.Alice, 'start_dedicated_contact')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for profile in ('private', 'main'):
            self.select_contacts(profile)
            for side in session.sides:
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_save_profile_settings_and_keep_overnight_hours_after_reopening(self) -> None:
        """Keep the chosen Time-zone and hours, including an equal-time day, after login."""
        session = self.session
        main    = self.address(User.Alice, 'main')
        self.set_time('2026-01-05T20:59:00+00:00')
        run_action(session, User.Alice, 'set_overnight_schedule', profile='main', enabled=True)
        wait_for_profile_route(session, main, online=False)
        run_action(session, User.Bob, 'check_peer_presence', online=False)
        session.restart()
        run_action(session, User.Alice, 'cancel_schedule_edits_after_restart', profile='main')
        self.select_contacts('main')
        wait_for_profile_route(session, main, online=False)
        run_action(session, User.Bob, 'check_peer_presence', online=False)

        before_start = 'Bob queued before Monday 23:00 Helsinki'
        queued_file  = 'bob-before-overnight-schedule-start.bin'
        run_action(session, User.Bob, 'send_message', text=before_start)
        run_action(session, User.Bob, 'send_file', file_name=queued_file)
        run_action(session, User.Alice, 'check_message_absent', text=before_start)

        # A January Helsinki clock is two hours ahead of these controlled UTC instants.
        cases = (('Monday 23:00', '2026-01-05T21:00:00+00:00', True),
                 ('Monday 23:59', '2026-01-05T21:59:00+00:00', True),
                 ('Tuesday 00:00', '2026-01-05T22:00:00+00:00', True),
                 ('Tuesday 00:59', '2026-01-05T22:59:00+00:00', True),
                 ('Tuesday 01:00', '2026-01-05T23:00:00+00:00', False),
                 ('Tuesday 23:30', '2026-01-06T21:30:00+00:00', False),
                 ('Wednesday 08:00, equal Start at and Stop at', '2026-01-07T06:00:00+00:00', False))
        for label, timestamp, online in cases:
            with self.subTest(local_time=label, online=online):
                # Force the opposite state first, so a stale publication cannot pass a boundary check.
                if session.router.has_route(main) == online:
                    baseline = '2026-01-05T20:59:00+00:00' if online else '2026-01-05T21:30:00+00:00'
                    self.set_time(baseline)
                    wait_for_profile_route(session, main, online=not online)
                self.select_contacts('main')
                if label == 'Monday 23:00':
                    run_action(session, User.Alice, 'watch_incoming_file')
                self.set_time(timestamp)
                wait_for_profile_route(session, main, online=online)
                run_action(session, User.Bob, 'check_peer_presence', online=online)
                for side, profile in ((User.Alice, 'private'), (User.Bob, 'main'), (User.Bob, 'private')):
                    self.assertTrue(session.router.has_route(self.address(side, profile)),
                                    'The scheduled profile changed an unrelated service route')
                if label == 'Monday 23:00':
                    run_action(session, User.Alice, 'check_message', text=before_start, direction=MsgDir.Incoming)
                    run_action(session, User.Alice, 'check_file', file_name=queued_file)
                if online:
                    self.exchange_messages('main', label)
                self.exchange_messages('private', label)
                self.assertEqual(session.router.has_route(main), online, 'Sibling traffic changed the scheduled route')

        self.select_contacts('main')
        after_stop = 'Bob queued after the overnight schedule stopped'
        run_action(session, User.Bob, 'send_message', text=after_stop)
        run_action(session, User.Alice, 'check_message_absent', text=after_stop)
        run_action(session, User.Alice, 'set_overnight_schedule', profile='main', enabled=False)
        wait_for_profile_route(session, main, online=True)
        run_action(session, User.Bob, 'check_peer_presence', online=True)
        run_action(session, User.Alice, 'check_message', text=after_stop, direction=MsgDir.Incoming)
        (session.shared / 'alice.policy_clock').unlink()
        self.exchange_messages('main', 'after disabling schedule')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            deliver_file(session, sender, receiver, f'{sender}-after-disabling-schedule.bin')

    def address(self,
                side    : User,
                profile : str,
                ) -> str:
        """Read the exact Main or Private profile address from this test's handoff."""
        record = 'address' if profile == 'main' else 'dedicated_address'
        return str(json.loads((self.session.shared / f'{side}.{record}.json').read_text(encoding='utf-8'))['address'])

    def set_time(self, timestamp: str) -> None:
        """Replace Relay's opt-in policy clock atomically without changing the host clock."""
        clock   = self.session.shared / 'alice.policy_clock'
        pending = clock.with_suffix('.next')
        pending.write_text(timestamp, encoding='ascii')
        pending.replace(clock)

    def select_contacts(self, profile: str) -> None:
        """Select the full owning profile/contact pair on both installations."""
        for side in self.session.sides:
            run_action(self.session, side, 'select_history_contact', which=profile)

    def exchange_messages(
            self,
            profile : str,
            marker  : str,
            ) -> None:
        """Deliver and save a fresh message in both directions on the requested route."""
        session = self.session
        self.select_contacts(profile)
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} to {receiver} on {profile} at {marker}'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)


if __name__ == '__main__':
    unittest.main()
