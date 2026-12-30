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

from tests.end_to_end.common.e2e_settings import WIPE_EXIT_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PAIRS = ((User.Alice, User.Bob), (User.Bob, User.Alice), (User.Chuck, User.David), (User.David, User.Chuck))


class TestWipeRegistration(unittest.TestCase):
    """Delete four disposable installations with shutdown mocked, then register in the same empty paths."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore guarded users and populate real favorites, histories, and a four-person group."""
        self.session = load_test_users(self, wipe=True)
        for side, peer in PAIRS:
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)
            run_action(self.session, side, 'exercise_emoji_favorites', which=peer, setting='contact',
                       method='star', value='👍🏽', enabled=True, order=['👍🏽'])
            run_action(self.session, side, 'check_emoji_favorites_rekey', method='before', order=['👍🏽'])
        for side, peer in PAIRS:
            run_action(self.session, side, 'send_after_abandoned_edit', text=f'{side} history removed by wipe')
            run_action(self.session, peer, 'check_message', text=f'{side} history removed by wipe', direction=MsgDir.Incoming)
            for viewer in (side, peer):
                run_action(self.session, viewer, 'check_saved_message', text=f'{side} history removed by wipe')
        for side, peer in PAIRS:
            for sender in (side, peer):
                run_action(self.session, side, 'check_saved_message', text=f'{sender} history removed by wipe')
        run_action(self.session, User.Alice, 'create_group')
        run_action(self.session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in self.session.sides if peer != side]
            run_action(self.session, side, 'join_expanded_group', name='Friends', members=members)

    def test_wipe_installation_and_register_again_without_old_data(self) -> None:
        """Wipe populated copies through menu and command, then require new accounts, keys, and empty stores."""
        session = self.session

        original_dirs = dict(session.working_dirs)
        old_addresses  = {side: json.loads((session.shared / f'{side}.address.json').read_text())['address']
                        for side in session.sides}
        old_keys = {side: json.loads((session.shared / f'{side}.local_key_digest.json').read_text())['sha256']
                    for side in session.sides}
        favorite_paths: dict[str, Path] = {}
        for side in session.sides:
            working = original_dirs[side]
            self.assertTrue(working.resolve().is_relative_to(session.root.resolve()))
            self.assertFalse(working.resolve().is_relative_to(Path.home().resolve()))
            guard = json.loads((session.shared / f'{side}.wipe_guard_ready.json').read_text())
            self.assertEqual(guard, {'shutdown_mocked': 'true', 'working': str(working.resolve())})
            snapshot = json.loads((session.shared / f'{side}.emoji_favorites_ciphertext.json').read_text())
            favorite_paths[side] = Path(snapshot['path'])
            self.assertTrue(favorite_paths[side].is_relative_to(working.resolve()))
            marker = working / 'external_files' / 'wipe-marker'
            marker.parent.mkdir(exist_ok=True)
            marker.write_text('old received file', encoding='ascii')
        for side in session.sides:
            if side in (User.Alice, User.Chuck):
                session.send(side, 'confirm_wipe')
            else:
                session.send(side, 'wipe_emoji_favorites', order=['👍🏽'])
        for side in session.sides:
            with self.subTest(viewer=side, phase='deleted'):
                self.assertEqual(session.processes[side].wait(timeout=WIPE_EXIT_TIMEOUT_SECONDS), 0)
                deleted = json.loads((session.shared / f'{side}.wipe_deleted.json').read_text())
                self.assertEqual(deleted, {'working': str(original_dirs[side].resolve())})
                self.assertFalse(favorite_paths[side].exists())
                self.assertFalse(original_dirs[side].exists())

        session.restart_after_wipe()
        for side in session.sides:
            with self.subTest(viewer=side, phase='registered'):
                self.assertEqual(session.working_dirs[side], original_dirs[side])
                address = json.loads((session.shared / f'{side}.address.json').read_text())['address']
                key     = json.loads((session.shared / f'{side}.local_key_digest.json').read_text())['sha256']
                self.assertNotIn(address, old_addresses.values())
                self.assertNotEqual(key, old_keys[side])
                self.assertFalse((original_dirs[side] / 'external_files' / 'wipe-marker').exists())
                run_action(session, side, 'check_fresh_wipe_state')


if __name__ == '__main__':
    unittest.main()
