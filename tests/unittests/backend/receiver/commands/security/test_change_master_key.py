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

from datetime import datetime
from queue import Queue
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

from src.backend.receiver.commands.security.change_master_key import change_master_key
from src.common.exceptions import SoftError
from src.common.types_custom import BoolReplaceDB
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey as DatabaseMasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.database.rekeying import DatabaseRekeying, RekeyingError
from src.gui.receiver.backend_and_state.window_state import WindowList


class RekeyDatabase:
    """Record temporary database writes under a shared migration ID."""

    def __init__(self,
                 name       : str,
                 events     : list[tuple[str, str, Any]],
                 *,
                 has_keyset : bool = False
                 ) -> None:
        self.name       = name
        self.events     = events
        self.has_keyset = has_keyset

    def rekey_to_temp_db(self,
                         master_key   : Any,
                         *,
                         migration_id : str,
                         ) -> None:
        """Record creation of a verified temporary database."""
        self.events.append(('rekey', self.name, (master_key, migration_id)))


class MasterKey:
    """Record authentication, derivation, and database replacement."""

    def __init__(self,
                 events        : list[tuple[str, str, Any]],
                 authenticated : bool = True
                 ) -> None:
        self.events        = events
        self.authenticated = authenticated

        self.verify_rekeyed_database = Mock()
        self.rekeying = Mock(spec=DatabaseRekeying,
                             migration_id='ab' * 16,
                             commit=Mock(side_effect=lambda count: events.append(('migration', 'commit', count))),
                             complete=Mock(side_effect=lambda verify: events.append(('migration', 'complete', verify))))

    def authenticate_action(self) -> bool:
        """Record and return the configured authentication decision."""
        self.events.append(('master', 'authenticate', None))
        return self.authenticated

    def new_master_key(self, *, replace: BoolReplaceDB) -> None:
        """Record replacement-key derivation policy."""
        self.events.append(('master', 'derive', replace))

    def stage_replacement_login(self) -> Mock:
        """Record login staging and return the shared recoverable migration."""
        self.events.append(('master', 'stage', None))
        return self.rekeying

    def replace_database_data(self, *, login_already_promoted: bool) -> None:
        """Record activation of the replacement master-key data."""
        self.events.append(('master', 'replace', login_already_promoted))


class TestChangeMasterKey(unittest.TestCase):
    """Test GUI delegation, authentication, and two-phase database migration."""

    def setUp(self) -> None:
        """Create a stable timestamp and system-message sink."""
        self.ts      = datetime(2026, 9, 20, 12, 30)
        self.message = Mock()

    def call_change(self,
                    master_key: MasterKey,
                    databases: tuple[RekeyDatabase, ...],
                    local_key: RekeyDatabase,
                    *,
                    queues: Any = None,
                    gui: bool = False,
                    ) -> None:
        """Invoke rotation with databases in production argument order."""
        contacts, keys, groups, settings, logs, profiles = databases
        windows = SimpleNamespace(gui_message_queue=object() if gui else None,
                                  sys_msg_win=SimpleNamespace(add_new_system_message=self.message))

        change_master_key(cast(MessageLog, cast(object, logs)), self.ts,
                          cast(WindowList, cast(object, windows)),
                          cast(ContactList, cast(object, contacts)),
                          cast(GroupList, cast(object, groups)),
                          cast(Settings, cast(object, settings)),
                          cast(DatabaseMasterKey, cast(object, master_key)),
                          cast(KeyStore, cast(object, keys)),
                          cast(LocalKeyDB, cast(object, local_key)),
                          cast(ProfileDirectory, cast(object, profiles)),
                          queues)

    @staticmethod
    def databases(events: list[tuple[str, str, Any]]) -> tuple[RekeyDatabase, ...]:
        """Create databases in convenient argument order."""
        return tuple(RekeyDatabase(name, events)
                     for name in ('contacts', 'keys', 'groups', 'settings', 'logs', 'profiles'))

    def test_gui_request_returns_before_authentication_or_mutation(self) -> None:
        """Delegate password entry to the GUI without touching encrypted state."""
        events: list[tuple[str, str, Any]] = []

        master_key = MasterKey(events)
        databases  = self.databases(events)
        local_key  = RekeyDatabase('local', events, has_keyset=True)
        queues     = SimpleNamespace(receiver_master_password_change_requests=Queue())

        self.call_change(master_key, databases, local_key, queues=queues, gui=True)

        self.assertIs(queues.receiver_master_password_change_requests.get_nowait(), True)
        self.assertTrue(queues.receiver_master_password_change_requests.empty())
        self.assertEqual(events, [])
        self.message.assert_not_called()

    def test_invalid_password_prevents_derivation_and_database_changes(self) -> None:
        """Authenticate before deriving a key or creating any temporary database."""
        events: list[tuple[str, str, Any]] = []
        master_key = MasterKey(events, authenticated=False)

        with self.assertRaises(SoftError) as raised:
            self.call_change(master_key, self.databases(events), RekeyDatabase('local', events))

        self.assertEqual(raised.exception.message, 'Error: Invalid password.')
        self.assertTrue(raised.exception.clear_after)
        self.assertEqual(raised.exception.clear_delay, 1)
        self.assertEqual(raised.exception.padding_top, 2)
        self.assertEqual(events, [('master', 'authenticate', None)])
        self.message.assert_not_called()

    def test_rotation_rekeys_every_database_before_any_migration(self) -> None:
        """Prepare and verify all temporary stores before replacing active databases."""
        events: list[tuple[str, str, Any]] = []
        master_key = MasterKey(events)
        databases  = self.databases(events)
        local_key  = RekeyDatabase('local', events)

        self.call_change(master_key, databases, local_key)

        names = ('contacts', 'keys', 'groups', 'settings', 'logs', 'profiles')
        expected = ([('master', 'authenticate', None),
                     ('master', 'derive',       BoolReplaceDB(False)),
                     ('master', 'stage',        None)]
                    + [('rekey', name, (master_key, master_key.rekeying.migration_id)) for name in names]
                    + [('migration', 'commit',   7),
                       ('migration', 'complete', master_key.verify_rekeyed_database),
                       ('master',    'replace',  True)])
        self.assertEqual(events, expected)
        self.message.assert_called_once_with(self.ts, 'Changed Receiver master password.')

    def test_local_key_database_is_prepared_first_and_included_in_commit(self) -> None:
        """Stage the local key first and include it exactly once in the committed set."""
        events: list[tuple[str, str, Any]] = []
        master_key = MasterKey(events)
        databases  = self.databases(events)
        local_key  = RekeyDatabase('local', events, has_keyset=True)

        self.call_change(master_key, databases, local_key)

        names = ('contacts', 'keys', 'groups', 'settings', 'logs', 'profiles')
        expected = ([('master', 'authenticate', None),
                     ('master', 'derive',       BoolReplaceDB(False)),
                     ('master', 'stage',        None)]
                    + [('rekey', name, (master_key, master_key.rekeying.migration_id))
                       for name in ('local',) + names]
                    + [('migration', 'commit',   8),
                       ('migration', 'complete', master_key.verify_rekeyed_database),
                       ('master',    'replace',  True)])
        self.assertEqual(events, expected)

    def test_failed_commit_completion_or_key_replacement_requires_restart(self) -> None:
        """Preserve each failure as the cause and withhold success feedback."""
        for operation in ('commit', 'complete', 'replace_database_data'):
            for error in (OSError('disk failed'), KeyboardInterrupt(), SystemExit()):
                with self.subTest(operation=operation, error=type(error).__name__):
                    events: list[tuple[str, str, Any]] = []
                    master_key = MasterKey(events)
                    target = master_key if operation == 'replace_database_data' else master_key.rekeying
                    with patch.object(target, operation, side_effect=error):
                        with self.assertRaisesRegex(RekeyingError, 'Restart Receiver') as raised:
                            self.call_change(master_key, self.databases(events), RekeyDatabase('local', events))
                    self.assertIs(raised.exception.__cause__, error)
                    self.assertFalse(any(event[:2] == ('master', 'replace') for event in events))
                    if operation == 'commit':
                        master_key.rekeying.complete.assert_not_called()
                    self.message.assert_not_called()


if __name__ == '__main__':
    unittest.main()
