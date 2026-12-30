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
import os
import unittest

from pathlib import Path
from unittest.mock import patch

from src.common.utils.io_replay import FILE_CACHE_DIR_NAME, INCOMING_DIR_NAME, OUTGOING_DIR_NAME
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestReceiverLocalWipe(unittest.TestCase):
    """Erase only Receiver data after explicit consent and preserve neighboring installations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two guarded installations with a saved conversation to preserve or erase."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_RECEIVER_WIPE': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob), wipe=True)
        for side in self.session.sides:
            working = self.session.working_dirs[side]
            self.assertTrue(working.resolve().is_relative_to(self.session.root.resolve()))
            guard = json.loads((self.session.shared / f'{side}.wipe_guard_ready.json').read_text())
            self.assertEqual(guard, {'shutdown_mocked': 'true', 'working': str(working.resolve())})
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
        run_action(self.session, User.Alice, 'send_message', text='Our conversation before Receiver wipe')
        run_action(self.session, User.Bob, 'check_message', text='Our conversation before Receiver wipe',
                   direction=MsgDir.Incoming)
        for side in self.session.sides:
            run_action(self.session, side, 'check_saved_message', text='Our conversation before Receiver wipe')

    def make_receiver_files(self) -> list[Path]:
        """Populate Receiver cache and export directories plus hidden and ordinary database files."""
        working = self.session.working_dirs[User.Alice]
        paths   = [working / 'user_data' / name for name in ('rx_wipe_marker', '.rx_wipe_marker')]
        for directory in (OUTGOING_DIR_NAME, INCOMING_DIR_NAME, FILE_CACHE_DIR_NAME):
            paths.append(working / directory / 'rx' / 'nested' / 'wipe-marker')
        for directory in ('received_files', 'exported_logs'):
            paths.append(working / 'external_files' / directory / 'nested' / 'wipe-marker')
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'Receiver data owned by this disposable installation')
        return paths

    def make_sibling_files(self) -> list[Path]:
        """Place neighboring data beside the Receiver files to detect deletion beyond its scope."""
        paths: list[Path] = []
        for side in self.session.sides:
            working = self.session.working_dirs[side]
            for name in ('tx_wipe_marker', '.tx_wipe_marker', 'rp_wipe_marker', '.rp_wipe_marker'):
                paths.append(working / 'user_data' / name)
            for directory in (OUTGOING_DIR_NAME, INCOMING_DIR_NAME, FILE_CACHE_DIR_NAME):
                for program in ('tx', 'rp'):
                    paths.append(working / directory / program / 'nested' / 'keep-marker')
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'Keep neighboring program and installation data')
        return paths

    def check_chat_still_works(self, text: str) -> None:
        """Keep both message directions and the saved pre-wipe conversation usable after cancellation."""
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            message = f'{sender}: {text}'
            run_action(self.session, sender, 'send_message', text=message)
            run_action(self.session, recipient, 'check_message', text=message, direction=MsgDir.Incoming)
        for side in self.session.sides:
            run_action(self.session, side, 'check_saved_message', text='Our conversation before Receiver wipe')

    def test_canceling_or_closing_receiver_wipe_keeps_my_files_chats_and_other_programs_running(self) -> None:
        """Cancel, press Escape, and close the warning without deleting data or stopping workers."""
        receiver_files = self.make_receiver_files()
        sibling_files  = self.make_sibling_files()
        saved_files    = {path: path.read_bytes() for path in receiver_files + sibling_files}
        for method in ('cancel', 'escape', 'close'):
            with self.subTest(dismissal=method):
                run_action(self.session, User.Alice, 'receiver_wipe', method=method)
                for path, contents in saved_files.items():
                    self.assertEqual(path.read_bytes(), contents)
                self.assertFalse((self.session.shared / 'alice.receiver_wiped.json').exists())
                self.check_chat_still_works(f'Chat still works after {method} in Receiver wipe')
        self.session.restart()
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        self.check_chat_still_works('Chat still works after canceling Receiver wipe and restarting')
        for path, contents in saved_files.items():
            self.assertEqual(path.read_bytes(), contents)

    def test_wiping_receiver_erases_its_data_and_reopens_registration_without_erasing_other_programs(self) -> None:
        """Stop Receiver workers, erase its files, preserve siblings, and register an empty Receiver after restart."""
        session = self.session
        working = session.working_dirs[User.Alice]

        receiver_files = self.make_receiver_files()
        sibling_files  = self.make_sibling_files()
        saved_siblings = {path: path.read_bytes() for path in sibling_files}
        saved_logins   = {side: (session.working_dirs[side] / 'user_data' / 'tx_login_data').read_bytes()
                          for side in session.sides}
        bob_login = (session.working_dirs[User.Bob] / 'user_data' / 'rx_login_data').read_bytes()
        old_login = (working / 'user_data' / 'rx_login_data').read_bytes()

        run_action(session, User.Alice, 'receiver_wipe', method='confirm')
        receipt = json.loads((session.shared / 'alice.receiver_wiped.json').read_text())
        self.assertEqual(receipt, {'workers_stopped_before_deletion': 'true'})
        self.assertTrue(working.is_dir())
        for path in receiver_files:
            self.assertFalse(path.exists(), str(path))
        self.assertEqual(list((working / 'user_data').glob('rx_*')), [])
        self.assertEqual(list((working / 'user_data').glob('.rx_*')), [])
        for directory in (OUTGOING_DIR_NAME, INCOMING_DIR_NAME, FILE_CACHE_DIR_NAME):
            self.assertFalse((working / directory / 'rx').exists())
        for directory in ('received_files', 'exported_logs'):
            self.assertFalse((working / 'external_files' / directory).exists())
        for path, contents in saved_siblings.items():
            self.assertEqual(path.read_bytes(), contents)
        for side in session.sides:
            self.assertEqual((session.working_dirs[side] / 'user_data' / 'tx_login_data').read_bytes(), saved_logins[side])
            self.assertIsNone(session.processes[side].poll())
            self.assertFalse((session.shared / f'{side}.poweroff_mocked.json').exists())
            self.assertFalse((session.shared / f'{side}.wipe_deleted.json').exists())
        self.assertEqual((session.working_dirs[User.Bob] / 'user_data' / 'rx_login_data').read_bytes(), bob_login)

        run_action(session, User.Bob, 'check_saved_message', text='Our conversation before Receiver wipe')
        run_action(session, User.Alice, 'send_after_receiver_wipe',
                   text='My Transmitter and Relay still work after Receiver wipe')
        run_action(session, User.Bob, 'check_message', text='My Transmitter and Relay still work after Receiver wipe',
                   direction=MsgDir.Incoming)
        session.restart()
        self.assertEqual(json.loads((session.shared / 'alice.receiver_registered.json').read_text()), {'empty': 'true'})
        self.assertNotEqual((working / 'user_data' / 'rx_login_data').read_bytes(), old_login)
        self.assertEqual((working / 'user_data' / 'tx_login_data').read_bytes(), saved_logins[User.Alice])
        self.assertEqual((session.working_dirs[User.Bob] / 'user_data' / 'rx_login_data').read_bytes(), bob_login)
        for path, contents in saved_siblings.items():
            self.assertEqual(path.read_bytes(), contents)
        run_action(session, User.Bob, 'prepare_settings_contact')
        run_action(session, User.Bob, 'check_saved_message', text='Our conversation before Receiver wipe')

    def test_receiver_reports_a_failed_wipe_and_finishes_it_when_i_close_the_window_again(self) -> None:
        """Keep wipe intent after a deletion failure and reopen to fresh Receiver registration after retry."""
        session = self.session
        shared  = session.shared

        marker = session.working_dirs[User.Alice] / 'user_data' / '.rx_00_wipe_blocked'
        marker.write_text('Receiver file that cannot be removed yet')
        fault = shared / 'alice.block_wipe'
        fault.touch()
        try:
            run_action(session, User.Alice, 'receiver_wipe', method='deletion_failure')
            self.assertEqual(marker.read_text(), 'Receiver file that cannot be removed yet')
            self.assertFalse((shared / 'alice.receiver_wiped.json').exists())
            self.assertFalse((shared / 'alice.poweroff_mocked.json').exists())
        finally:
            fault.unlink()

        run_action(session, User.Alice, 'retry_receiver_wipe')
        self.assertFalse(marker.exists())
        receipt = json.loads((shared / 'alice.receiver_wiped.json').read_text())
        self.assertEqual(receipt, {'workers_stopped_before_deletion': 'true'})
        self.assertFalse((shared / 'alice.poweroff_mocked.json').exists())
        session.restart()
        self.assertEqual(json.loads((shared / 'alice.receiver_registered.json').read_text()), {'empty': 'true'})
        run_action(session, User.Bob, 'prepare_settings_contact')
        run_action(session, User.Bob, 'check_saved_message', text='Our conversation before Receiver wipe')

    def test_receiver_hides_my_chat_and_asks_me_to_restart_after_it_stops(self) -> None:
        """Interrupt Receiver with a delivered chat open, then restart and exchange a fresh message."""
        session = self.session
        text    = 'Private conversation open when Receiver stops'
        run_action(session, User.Bob, 'send_message', text=text)
        run_action(session, User.Alice, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'interrupt_receiver', text=text)

        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
        run_action(session, User.Alice, 'check_saved_message', text=text)
        self.check_chat_still_works('Chat works after restarting Receiver')


if __name__ == '__main__':
    unittest.main()
