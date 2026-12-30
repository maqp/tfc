#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.
"""

import hashlib
import os
import signal
import time
import unittest

from pathlib import Path
from unittest.mock import patch

from src.common.statics import DataDir, DBName, ProgramID
from tests.end_to_end.common.e2e_settings import DATABASE_CHECKPOINT_TIMEOUT_SECONDS, PROCESS_TERMINATION_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


FAVORITES     = ('😀',)
SAVED_MESSAGE = 'A saved message before the interruption'


def database_digest(path: Path) -> str:
    """Compare complete database versions without exposing their contents."""
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


class TestDatabaseRecovery(unittest.TestCase):
    """Keep an installation usable when power is lost during grouped writes."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Save real history and favorites in isolated, working installations."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_DATABASE_RECOVERY': '1'}))
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
        run_action(self.session, User.Alice, 'exercise_emoji_favorites', which=User.Bob, setting='contact',
                   method='star', value=FAVORITES[0], enabled=True, order=list(FAVORITES))
        run_action(self.session, User.Alice, 'check_emoji_favorites_rekey', method='before', order=list(FAVORITES))
        run_action(self.session, User.Alice, 'send_message', text=SAVED_MESSAGE)
        run_action(self.session, User.Alice, 'check_saved_message', text=SAVED_MESSAGE)

    def interrupt_at(self,
                     change  : str,
                     program : ProgramID,
                     phase   : str,
                     ) -> dict[Path, str]:
        """Arm the break and capture the active files before initiating the change."""
        directory = self.session.working_dirs[User.Alice] / DataDir.USER_DATA
        original  = {path: database_digest(path) for path in directory.glob(f'{program}_*') if path.is_file()}
        publish(self.session.shared / 'alice.database_interruption.json',
                {'change': change, 'program': program, 'phase': phase,
                 'armed': 'no' if change == 'contact-keys' else 'yes'})
        return original

    def restart_at_commit(self,
                          program        : ProgramID,
                          phase          : str,
                          original       : dict[Path, str],
                          *,
                          password_page  : str = '',
                          interrupt_bob  : bool = False,
                          ) -> None:
        """Stop the paused writer, restart normally, and check every database in the transaction."""
        session  = self.session
        reached  = session.shared / 'alice.database_commit_reached.json'
        deadline = time.monotonic() + DATABASE_CHECKPOINT_TIMEOUT_SECONDS
        record   = read_record(reached)
        while record is None and time.monotonic() < deadline:
            session.check_workers()
            time.sleep(0.1)
            record = read_record(reached)
        if record is None:
            session.print_logs()
            self.fail('The write did not reach the armed commit boundary')

        sides = session.sides if interrupt_bob else (User.Alice,)
        for side in sides:
            process = session.processes[side]
            os.killpg(process.pid, signal.SIGKILL)
            self.assertEqual(process.wait(timeout=PROCESS_TERMINATION_TIMEOUT_SECONDS), -signal.SIGKILL)

        directory = session.working_dirs[User.Alice] / DataDir.USER_DATA
        migration = record['migration_id']
        suffix    = f'_rekey_{migration}'
        staged    = sorted(directory.glob(f'{program}_*{suffix}'))
        marker    = directory / f'{program}_rekey_complete_{migration}'
        committed = phase == 'after'
        self.assertEqual(marker.is_file(), committed)
        self.assertGreaterEqual(len(staged), 2)
        if password_page:
            names = {DBName.LOGIN_DATA, DBName.CONTACTS, DBName.GROUPS, DBName.KEY_STORE,
                     DBName.LOCAL_KEY, DBName.MESSAGE_LOG, DBName.ONION_DB, DBName.SETTINGS}
            if program == ProgramID.TX:
                names.update({DBName.BUFFER_KEY, DBName.EMOJI_FAVORITES, DBName.PENDING_KEYS, DBName.SCHEDULED_MESSAGES})
            self.assertEqual({path.name.removeprefix(f'{program}_').removesuffix(suffix) for path in staged}, names)

        expected: dict[Path, str] = {}
        for replacement in staged:
            active = directory / replacement.name.removesuffix(suffix)
            if original:
                self.assertEqual(database_digest(active), original[active], active.name)
            expected[active] = database_digest(replacement if committed else active)

        reached.unlink()
        (session.shared / 'alice.database_interruption.json').unlink()
        if password_page:
            publish(session.shared / 'alice.database_recovery_login.json', {'endpoint': password_page, 'phase': phase})
        for side in sides:
            for kind in ('ready', 'error', 'result', 'command', 'stage'):
                (session.shared / f'{side}.{kind}.json').unlink(missing_ok=True)
            session.launch(side, resume=True,
                           password_changed=(side == User.Alice and committed and password_page == 'transmitter'))
        deadline = time.monotonic() + DATABASE_CHECKPOINT_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            session.check_workers()
            if all((session.shared / f'{side}.ready.json').exists() for side in sides):
                break
            time.sleep(0.1)
        else:
            session.print_logs()
            self.fail('The interrupted installation did not reopen through its login screens')

        self.assertFalse(list(directory.glob(f'{program}_*{suffix}*')))
        self.assertFalse(marker.exists())
        for active, digest in expected.items():
            self.assertEqual(database_digest(active), digest, active.name)

    def verify_saved_conversations(self,
                                   phase              : str,
                                   *,
                                   favorites_rekeyed  : bool = False,
                                   ) -> None:
        """Read the saved data and prove the original friendship can still exchange messages."""
        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'load_history', method='command', keep=SAVED_MESSAGE)
        run_action(session, User.Alice, 'check_emoji_favorites_rekey',
                   method='after' if favorites_rekeyed else 'before', order=list(FAVORITES))
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can still send after {phase}'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def change_password_and_restart(self,
                                    endpoint : str,
                                    program  : ProgramID,
                                    phase    : str,
                                    ) -> None:
        """Interrupt the GUI password change and require the expected password and data."""
        original = self.interrupt_at('password', program, phase)
        self.session.send(User.Alice, 'change_master_password', which=endpoint)
        self.restart_at_commit(program, phase, original, password_page=endpoint)
        self.verify_saved_conversations(f'{endpoint} password interruption {phase} commit',
                                        favorites_rekeyed=endpoint == 'transmitter' and phase == 'after')

    def test_transmitter_keeps_my_old_password_when_the_change_is_interrupted_before_commit(self) -> None:
        """Keep the original Transmitter login and encrypted data after an uncommitted change."""
        self.change_password_and_restart('transmitter', ProgramID.TX, 'before')

    def test_transmitter_accepts_my_new_password_when_the_change_is_interrupted_after_commit(self) -> None:
        """Finish the committed Transmitter change and reopen history and favorites with the new password."""
        self.change_password_and_restart('transmitter', ProgramID.TX, 'after')

    def test_receiver_keeps_my_old_password_when_the_change_is_interrupted_before_commit(self) -> None:
        """Keep the original Receiver login and encrypted data after an uncommitted change."""
        self.change_password_and_restart('receiver', ProgramID.RX, 'before')

    def test_receiver_accepts_my_new_password_when_the_change_is_interrupted_after_commit(self) -> None:
        """Finish the committed Receiver change and reopen its original conversations with the new password."""
        self.change_password_and_restart('receiver', ProgramID.RX, 'after')

    def recover_receiver_changes(self, phase: str) -> None:
        """Recover all three Receiver write sets, then prove the existing group still works."""
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')

        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_numeric_setting', setting='max_number_of_contacts', value=200)
        original = self.interrupt_at('capacity', ProgramID.RX, phase)
        session.send(User.Alice, 'save_settings_changes')
        self.restart_at_commit(ProgramID.RX, phase, original)
        run_action(session, User.Alice, 'check_setting_owner', which='receiver', setting='max_number_of_contacts',
                   value=200 if phase == 'after' else 300)

        original = self.interrupt_at('profile', ProgramID.RX, phase)
        run_action(session, User.Alice, 'create_profile_during_recovery_test', phase=phase)
        self.restart_at_commit(ProgramID.RX, phase, original)
        run_action(session, User.Alice, 'check_recovered_profile', phase=phase)

        self.interrupt_at('contact-keys', ProgramID.RX, phase)
        session.send(User.Alice, 'add_peer_contact', which=User.Bob, profile='work')
        session.send(User.Bob, 'add_peer_contact', which=User.Alice, method='work')
        self.restart_at_commit(ProgramID.RX, phase, {}, interrupt_bob=True)
        run_action(session, User.Alice, 'check_recovered_contact_keys', phase=phase)

        self.verify_saved_conversations(f'Receiver database interruptions {phase} commit')
        for side in session.sides:
            run_action(session, side, 'select_group')
        text = f'My group still works after interruptions {phase} commit'
        run_action(session, User.Bob, 'send_group_message', text=text)
        run_action(session, User.Alice, 'check_group_message', text=text, direction=MsgDir.Incoming)

    def test_receiver_keeps_my_previous_settings_profiles_and_keys_after_uncommitted_writes(self) -> None:
        """Roll back each interrupted group of Receiver databases and retain existing chats."""
        self.recover_receiver_changes('before')

    def test_receiver_finishes_saving_my_settings_profiles_and_keys_after_committed_writes(self) -> None:
        """Recover each committed group of Receiver databases and retain existing chats."""
        self.recover_receiver_changes('after')


if __name__ == '__main__':
    unittest.main()
