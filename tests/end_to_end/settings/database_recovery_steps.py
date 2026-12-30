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

import time

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.statics import DBName, KexStatus
from src.database.rekeying import DatabaseRekeying
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import (
    MLKEM1024X448KeyExchangeDialog,
)
from tests.end_to_end.common.e2e_settings import DATABASE_COMMIT_PAUSE_TIMEOUT_SECONDS, RESUME_LOGIN_TIMEOUT_SECONDS
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney
from tests.end_to_end.common.statics import User


RECEIVER_WRITES = {
    'contact-keys': {DBName.CONTACTS, DBName.KEY_STORE},
    'profile'     : {DBName.ONION_DB, DBName.CONTACTS, DBName.GROUPS, DBName.KEY_STORE},
    'capacity'    : {DBName.SETTINGS, DBName.CONTACTS, DBName.KEY_STORE},
}


# noinspection PyProtectedMember
@contextmanager
def hold_database_commit(request: Path, reached: Path) -> Iterator[None]:
    """Pause the real database writer at the requested durable commit boundary."""
    write_marker = DatabaseRekeying._write_commit_marker

    def write_commit_marker(migration: DatabaseRekeying) -> None:
        """Let the controller interrupt this writer with its real staged files intact."""
        interruption = read_record(request)
        if interruption is None or interruption['program'] != migration.program_id:
            write_marker(migration)
            return

        migration_id = migration.migration_id
        if not migration_id:
            raise AssertionError('The database writer did not assign a migration ID')
        prefix = f'{migration.program_id}_'
        suffix = f'_rekey_{migration_id}'
        names  = {path.name.removeprefix(prefix).removesuffix(suffix)
                  for path in migration.directory.glob(f'{prefix}*{suffix}')}

        change  = interruption['change']
        matches = DBName.LOGIN_DATA in names if change == 'password' else names == RECEIVER_WRITES[change]
        if not matches or interruption.get('armed') == 'no':
            write_marker(migration)
            return

        if interruption['phase'] == 'after':
            write_marker(migration)
        publish(reached, {'migration_id': migration_id})
        Event().wait(DATABASE_COMMIT_PAUSE_TIMEOUT_SECONDS)
        raise AssertionError('The controller did not stop the installation at the database commit')

    with patch.object(DatabaseRekeying, '_write_commit_marker', write_commit_marker):
        yield


# noinspection PyProtectedMember
class DatabaseRecoveryJourney(PreparedUsersJourney):
    """Reopen the isolated installation and check recovery through its normal GUI and backend."""

    def resume_login(self) -> None:
        """Reject the other password before unlocking the recovered endpoint."""
        login = read_record(self.file(self.side, 'database_recovery_login'))
        if login is None:
            super().resume_login()
            return
        changed  = login['endpoint']
        password = self.password_new if login['phase'] == 'after' else self.password_old
        rejected = self.password_old if login['phase'] == 'after' else self.password_new
        self.submit_login(changed, rejected)

        def unlock() -> None:
            """Submit the matching password to the affected endpoint and unlock its neighbor."""
            for endpoint in ('transmitter', 'receiver'):
                self.submit_login(endpoint, password if endpoint == changed else self.password_old)
            self.resume_navigation_deadline = time.monotonic() + RESUME_LOGIN_TIMEOUT_SECONDS
            self.later(self.resume_navigation)

        self.wait('the interrupted password change rejects the other password',
                  lambda: 'Invalid master password' in self.login_page(changed)._status.text(), unlock)

    def run_command(self, command: dict[str, str]) -> None:
        """Drive only the recovery checks that need access to the live application."""
        actions = {
            'create_profile_during_recovery_test': self.create_work_profile,
            'check_recovered_profile'           : self.check_recovered_profile,
            'check_recovered_contact_keys'      : self.check_recovered_contact_keys,
        }
        action = actions.get(command['action'])
        if action is None:
            super().run_command(command)
            return
        self.last_command = command['id']
        self.pending_id   = command['id']
        self.stage        = command['action']
        action(command['phase'])
        self.finish_command()

    def create_work_profile(self, phase: str) -> None:
        """Create Work through the GUI and record its Source identity before Receiver commits."""
        if phase not in ('before', 'after'):
            raise AssertionError('Work profile creation requires a planned interruption')
        popover = self.open_create_profile()
        QTest.keyClicks(popover.name_input, 'Work')
        QTest.mouseClick(popover.ok_button, Qt.MouseButton.LeftButton)
        work = self.profile('Work')
        publish(self.file(self.side, 'ordering_Work'), {'key': work.profile_pub_key, 'address': work.onion_address})

    def check_recovered_profile(self, phase: str) -> None:
        """Require Receiver to restore the exact profile directory selected by the commit marker."""
        window: LocalTestMainWindow = self.window
        backend = window.receiver.backend
        if backend is None:
            raise AssertionError('Receiver did not reopen its databases')
        expected = {self.required_record(self.side, 'address')['address']}
        if phase == 'after':
            expected.add(self.required_record(self.side, 'ordering_Work')['address'])
        if {profile.onion_address for profile in backend.list_profiles()} != expected:
            raise AssertionError('Receiver did not recover the expected profile directory')

    def submit_public_key(self, dialog: MLKEM1024X448KeyExchangeDialog) -> None:
        """Arm the interruption after the pending-contact code and before installing accepted keys."""
        path = self.file(self.side, 'database_interruption')
        interruption = read_record(path)
        if interruption is not None and interruption['change'] == 'contact-keys':
            publish(path, {**interruption, 'armed': 'yes'})
        super().submit_public_key(dialog)

    def check_recovered_contact_keys(self, phase: str) -> None:
        """Check the recovered Work contact and keys before returning to the original chat profile."""
        window: LocalTestMainWindow = self.window
        backend = window.receiver.backend
        if backend is None:
            raise AssertionError('Receiver did not reopen its contact and key databases')
        work     = OnionPublicKeyProfile.from_onion_address(self.required_record(self.side, 'ordering_Work')['address'])
        peer     = OnionPublicKeyContact.from_onion_address(self.required_record(User.Bob, 'address')['address'])
        contact  = backend.contact_list.get_contact_by_pub_key(peer, work)
        has_keys = backend.key_store.has_keyset(peer, work)
        if phase == 'after':
            if contact.kex_status == KexStatus.PUB_KEY_PENDING or not has_keys:
                raise AssertionError('Receiver lost the committed Work contact or its keys')
        elif contact.kex_status != KexStatus.PUB_KEY_PENDING or has_keys:
            raise AssertionError('Receiver exposed a partially installed Work contact after rolling back')

        # Send a real profile selection even when Source already reopened on Main.
        self.click_profile(self.required_record(self.side, 'ordering_Work')['key'])
        self.click_profile(self.main_profile_id)
