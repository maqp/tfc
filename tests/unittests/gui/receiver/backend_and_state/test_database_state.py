"""Test Receiver database construction, selection restoration, and coherent reloads.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import fcntl
import os
import unittest

from contextlib import ExitStack
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, Mock, patch

from src.common.exceptions import ValidationError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import DataDir, ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, IntLocalTestProfile
from src.common.utils.io import TFC_WORKING_DIR_ENV
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state import database_state
from src.gui.receiver.backend_and_state.database_state import ReceiverDatabaseState
from tests.factories import nick_to_profile_pub_key


class TestReceiverDatabaseState(unittest.TestCase):
    """Mock encrypted database constructors while checking every identity and object dependency."""

    def setUp(self) -> None:
        """Keep old and reopened database objects distinct and use a nondefault local-test profile."""
        self.key = Mock(spec=MasterKey)
        self.arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(True),
                                            BoolDataDiodeSockets(False), BoolQubes(False),
                                            local_test_profile=IntLocalTestProfile(17))
        self.state = ReceiverDatabaseState()
        self.state.master_key = self.key
        self.state.launch_arguments = self.arguments
        self.names = {'settings': Settings, 'profiles': ProfileDirectory, 'contact_list': ContactList,
                      'key_store': KeyStore, 'local_key_db': LocalKeyDB, 'group_list': GroupList,
                      'message_log': MessageLog}
        self.previous = {name: Mock(name=f'old_{name}') for name in self.names}
        self.reopened = {name: Mock(name=f'new_{name}') for name in self.names}
        for name, database in self.previous.items():
            setattr(self.state, name, database)
        self.work = nick_to_profile_pub_key('Work')
        self.family = nick_to_profile_pub_key('Family')
        self.third = nick_to_profile_pub_key('Third')
        self.previous['profiles'].active_profile_pub_key = self.family
        self.observations = {self.work: (True, 7), self.family: (False, 11), self.third: (True, 19)}
        self.previous['profiles'].observed_status_snapshot.return_value = self.observations
        self.reopened['profiles'].profile_pub_keys.return_value = (self.work, self.family, self.third)
        self.reopened['profiles'].active_profile_pub_key = self.work
        self.reopened['profiles'].select_profile.side_effect = (
            lambda profile: setattr(self.reopened['profiles'], 'active_profile_pub_key', profile))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        working_dir = self.stack.enter_context(TemporaryDirectory())
        self.database_directory = Path(working_dir) / DataDir.USER_DATA
        self.database_directory.mkdir()
        self.stack.enter_context(patch.dict(os.environ, {TFC_WORKING_DIR_ENV: working_dir}))

        self.constructors = {name: self.stack.enter_context(patch.object(
            database_state, constructor.__name__, return_value=self.reopened[name]))
                             for name, constructor in self.names.items()}
        self.calls = Mock()
        for name, constructor in self.constructors.items():
            self.calls.attach_mock(constructor, name)
        self.calls.attach_mock(self.reopened['profiles'].restore_observed_statuses, 'restore_observations')
        self.calls.attach_mock(self.reopened['profiles'].profile_pub_keys, 'profile_keys')
        self.calls.attach_mock(self.reopened['profiles'].select_profile, 'select')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_bundle_binds_each_database_to_same_key_settings_and_profiles(self) -> None:
        """A constructor cannot receive a database or profile directory from another bundle."""
        bundle = self.state._open_receiver_database_state(self.key, self.arguments)
        settings, profiles = self.reopened['settings'], self.reopened['profiles']
        self.assertEqual(self.calls.mock_calls, [call.settings(self.key, self.arguments), call.profiles(self.key, settings),
                                               call.contact_list(self.key, settings, profiles),
                                               call.key_store(self.key, settings, profiles), call.local_key_db(self.key, settings),
                                               call.group_list(self.key, settings, self.reopened['contact_list'], profiles),
                                               call.message_log(self.key, settings)])
        for name in self.names:
            with self.subTest(database=name):
                self.assertIs(getattr(bundle, name), self.reopened[name])
                self.assertIs(getattr(self.state, name), self.previous[name])

    def test_reload_restores_observations_and_exact_selected_profile_before_dependent_databases(self) -> None:
        """Reopening preserves Family selection and each profile's online observation."""
        self.state.reload_database_state()
        settings, profiles = self.reopened['settings'], self.reopened['profiles']
        self.assertEqual(self.calls.mock_calls, [call.settings(self.key, self.arguments), call.profiles(self.key, settings),
                                               call.restore_observations(self.observations), call.profile_keys(), call.select(self.family),
                                               call.contact_list(self.key, settings, profiles),
                                               call.key_store(self.key, settings, profiles, recover_pending_write=False),
                                               call.group_list(self.key, settings, self.reopened['contact_list'], profiles),
                                               call.message_log(self.key, settings)])
        for name in self.names:
            self.assertIs(getattr(self.state, name), self.previous[name] if name == 'local_key_db' else self.reopened[name])
        self.constructors['local_key_db'].assert_not_called()
        self.assertIs(self.state.master_key, self.key)
        self.assertIs(self.state.launch_arguments, self.arguments)
        self.assertIs(self.state.profiles.active_profile_pub_key, self.family)

    def test_explicit_local_key_reload_replaces_only_that_database_with_current_key_and_settings(self) -> None:
        """Password-change reloads must include local key state without using stale settings."""
        self.state.reload_database_state(include_local_key=True)
        self.constructors['local_key_db'].assert_called_once_with(self.key, self.reopened['settings'])
        self.assertIs(self.state.local_key_db, self.reopened['local_key_db'])
        self.assertEqual([invocation[0] for invocation in self.calls.mock_calls],
                         ['settings', 'profiles', 'restore_observations', 'profile_keys', 'select', 'contact_list',
                          'key_store', 'local_key_db', 'group_list', 'message_log'])

    def test_reload_excludes_database_replacements_while_reading_profile_partitions(self) -> None:
        """Keep the writer out from the first metadata read through the last partition read."""
        descriptor = os.open(self.database_directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)

        def verify_snapshot_lock(database_name: str, *_args: object, **_kwargs: object) -> Mock:
            """Check that another descriptor cannot lock the directory for a replacement."""
            with self.assertRaises(BlockingIOError):
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self.reopened[database_name]

        for name in ('settings', 'profiles', 'contact_list', 'key_store', 'group_list'):
            self.constructors[name].side_effect = partial(verify_snapshot_lock, name)

        self.state.reload_database_state()
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_absent_or_removed_selection_does_not_select_an_unrelated_profile(self) -> None:
        """The reopened directory keeps its own authenticated default when the old selection no longer exists."""
        for selected in (None, self.family):
            with self.subTest(selected=selected):
                self.previous['profiles'].active_profile_pub_key = selected
                self.reopened['profiles'].profile_pub_keys.return_value = (self.work, self.third)
                self.reopened['profiles'].select_profile.reset_mock()
                self.reopened['profiles'].profile_pub_keys.reset_mock()
                # Restore a distinct old bundle for the next reload attempt.
                for name, database in self.previous.items():
                    setattr(self.state, name, database)
                self.state.reload_database_state()
                self.reopened['profiles'].select_profile.assert_not_called()
                self.assertIs(self.state.profiles, self.reopened['profiles'])
                self.assertIs(self.state.profiles.active_profile_pub_key, self.work)
                self.assertEqual(self.reopened['profiles'].profile_pub_keys.call_count, int(selected is not None))

    def test_failed_reload_preserves_complete_previous_bundle(self) -> None:
        """Read/corruption errors cannot leave new profiles paired with old contacts or key stores."""
        for database in self.names:
            with self.subTest(failed_database=database):
                for name, old_database in self.previous.items():
                    setattr(self.state, name, old_database)
                    self.constructors[name].side_effect = None
                self.constructors[database].side_effect = OSError(f'{database} unavailable')
                with self.assertRaisesRegex(OSError, f'{database} unavailable'):
                    self.state.reload_database_state(include_local_key=True)
                for name in self.names:
                    self.assertIs(getattr(self.state, name), self.previous[name])

    def test_rejected_presence_snapshot_preserves_previous_profile_directory(self) -> None:
        """A changed profile capacity can reject old observations without publishing half of a reload."""
        self.reopened['profiles'].restore_observed_statuses.side_effect = ValidationError(
            'Receiver profile observation count exceeds capacity.')
        with self.assertRaisesRegex(ValidationError, 'observation count exceeds capacity'):
            self.state.reload_database_state()
        self.constructors['contact_list'].assert_not_called()
        for name in self.names:
            self.assertIs(getattr(self.state, name), self.previous[name])


if __name__ == '__main__':
    unittest.main()
