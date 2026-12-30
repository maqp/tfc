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

from pathlib import Path

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import wait_for_relay_buffers
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


PAIRS = ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.David), (User.David, User.Chuck))


class TestWipeCancellation(unittest.TestCase):
    """Cancel wipe in four guarded installations and retain identities, history, and saved favorites."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated saved users with shutdown commands mocked before their workers start."""
        self.session = load_test_users(self, wipe=True)
        for side, peer in PAIRS:
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)
            run_action(self.session, side, 'exercise_emoji_favorites', which=peer, setting='contact',
                       method='star', value='👍🏽', enabled=True, order=['👍🏽'])
            run_action(self.session, side, 'check_emoji_favorites_rekey', method='before', order=['👍🏽'])
        for side, peer in PAIRS:
            run_action(self.session, side, 'send_after_abandoned_edit', text=f'{side} saved before canceling wipe')
            run_action(self.session, peer, 'check_message', text=f'{side} saved before canceling wipe', direction=MsgDir.Incoming)
            for viewer in (side, peer):
                run_action(self.session, viewer, 'check_saved_message', text=f'{side} saved before canceling wipe')
        for side, peer in PAIRS:
            for sender in (side, peer):
                run_action(self.session, side, 'check_saved_message', text=f'{sender} saved before canceling wipe')

    def test_cancel_wipe_without_losing_addresses_history_or_emoji_favorites(self) -> None:
        """Cancel each authenticated prompt, restart, load the original logs, and continue both friendships."""
        session = self.session
        original_dirs = dict(session.working_dirs)
        original_addresses = {side: json.loads((session.shared / f'{side}.address.json').read_text())['address']
                             for side in session.sides}
        for side, peer in PAIRS:
            with self.subTest(viewer=side, phase='cancel'):
                working = original_dirs[side]
                self.assertTrue(working.resolve().is_relative_to(session.root.resolve()))
                self.assertFalse(working.resolve().is_relative_to(Path.home().resolve()))
                guard = json.loads((session.shared / f'{side}.wipe_guard_ready.json').read_text())
                self.assertEqual(guard, {'shutdown_mocked': 'true', 'working': str(working.resolve())})
                marker = working / 'wipe-cancellation-marker'
                marker.write_text('cancel must preserve this file', encoding='ascii')
                snapshot  = json.loads((session.shared / f'{side}.emoji_favorites_ciphertext.json').read_text())
                favorites = Path(snapshot['path'])
                self.assertTrue(favorites.is_relative_to(working.resolve()))
                before = favorites.read_bytes()
                run_action(session, side, 'cancel_wipe')
                self.assertEqual(marker.read_text(encoding='ascii'), 'cancel must preserve this file')
                self.assertEqual(favorites.read_bytes(), before)
                self.assertIsNone(session.processes[side].poll())
                self.assertFalse((session.shared / f'{side}.wipe_deleted.json').exists())
                self.assertFalse((session.shared / f'{side}.poweroff_mocked.json').exists())
                run_action(session, side, 'sort_emoji_favorites', which=peer, setting='contact', method='check', order=['👍🏽'])
                for sender in (side, peer):
                    run_action(session, side, 'check_saved_message', text=f'{sender} saved before canceling wipe')

        # Receiver history can be saved before Relay acknowledges the delivery.
        for side in session.sides:
            wait_for_relay_buffers(session, side, pending=False)
        session.restart()
        for side, peer in PAIRS:
            with self.subTest(viewer=side, phase='restart'):
                self.assertEqual(session.working_dirs[side], original_dirs[side])
                address = json.loads((session.shared / f'{side}.address.json').read_text())['address']
                self.assertEqual(address, original_addresses[side])
                self.assertTrue((original_dirs[side] / 'wipe-cancellation-marker').is_file())
                run_action(session, side, 'select_group_contact', which=peer)
                pair    = (User.Alice, User.Bob) if side in (User.Alice, User.Bob) else (User.Chuck, User.David)
                history = [f'{sender} saved before canceling wipe' for sender in pair]
                run_action(session, side, 'load_history', method='command', keep=f'{side} saved before canceling wipe',
                           order=history)
                run_action(session, side, 'sort_emoji_favorites', which=peer, setting='contact', method='check', order=['👍🏽'])

        # Finish checking unchanged histories before any peer can send fresh traffic.
        for side, peer in PAIRS:
            message = f'{side} still messages after canceled wipe'
            run_action(session, side, 'send_after_abandoned_edit', text=message)
            run_action(session, peer, 'check_message', text=message, direction=MsgDir.Incoming)


if __name__ == '__main__':
    unittest.main()
