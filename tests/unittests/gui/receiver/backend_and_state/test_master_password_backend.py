"""Test Receiver worker synchronization and ordered master-password database rekeying.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import io
import unittest

from contextlib import redirect_stdout
from multiprocessing.queues import Queue as ProcessQueue
from queue import Empty, Queue
from typing import cast
from unittest.mock import call, Mock, patch

from src.common.crypto.keys.keys_symmetric import MasterKeyRekeying
from src.common.queues import RxQueue
from src.common.statics import ReceiverOutputMgmt
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.database.rekeying import DatabaseRekeying, RekeyingError
from src.gui.receiver.backend_and_state.master_password_backend import ReceiverMasterPasswordBackend


class TestReceiverMasterPasswordBackend(unittest.TestCase):
    """Mock encrypted writes/KDF while retaining real queue protocol and rekey key types."""

    def setUp(self) -> None:
        """Give every database a distinct identity and record cross-database commit order."""
        self.backend = ReceiverMasterPasswordBackend()
        self.master_key = Mock(spec=MasterKey)
        self.master_key.authenticate_password.return_value = True
        self.rekeying = Mock(spec=DatabaseRekeying)
        self.rekeying.migration_id = '55' * 16
        self.master_key.stage_replacement_login.return_value = self.rekeying
        self.replacement_key = MasterKeyRekeying(bytes(reversed(range(32))))
        self.master_key.active_rekeying_key.return_value = self.replacement_key
        self.derivations = [(1, 2048, 16, 1, 3)]

        def derive(_password, report) -> None:
            """Emit real KDF callback arguments and terminal output that GUI operations must suppress."""
            print('KDF terminal output')
            for parameters in self.derivations:
                report(*parameters)

        self.master_key.create_replacement_key_from_password.side_effect = derive
        self.backend.master_key = self.master_key
        self.databases = {name: Mock(spec=database) for name, database in
                          [('contact_list', ContactList), ('key_store', KeyStore), ('group_list', GroupList),
                           ('settings', Settings), ('message_log', MessageLog), ('profiles', ProfileDirectory),
                           ('local_key_db', LocalKeyDB)]}
        for name, database in self.databases.items():
            setattr(self.backend, name, database)
        self.databases['local_key_db'].has_keyset = True
        self.calls = Mock()
        self.calls.attach_mock(self.master_key, 'master_key')
        self.calls.attach_mock(self.rekeying, 'rekeying')
        for name, database in self.databases.items():
            self.calls.attach_mock(database, name)
        with patch('src.common.queues.Queue', Queue):
            self.queues = RxQueue()
        self.management       = self.queues.receiver_output_mgmt
        self.acknowledgements = self.queues.receiver_output_ack
        self.backend.queues = self.queues

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_pause_and_resume_send_exact_commands_and_active_replacement_key(self) -> None:
        """A pause is acknowledged before resume installs the current key in the existing worker."""
        self.acknowledgements.put(ReceiverOutputMgmt.WAIT_FOR_SYNC)
        self.backend.pause_receiver_output()
        self.acknowledgements.put(ReceiverOutputMgmt.UPDATE_MASTER_KEY)
        self.backend.resume_receiver_output()
        self.assertEqual(self.management.get_nowait(), (ReceiverOutputMgmt.WAIT_FOR_SYNC,))
        self.assertEqual(self.management.get_nowait(), (ReceiverOutputMgmt.UPDATE_MASTER_KEY, self.replacement_key))
        self.assertTrue(self.management.empty())
        self.assertTrue(self.acknowledgements.empty())
        self.master_key.active_rekeying_key.assert_called_once_with()

    def test_resume_discards_stale_pause_acknowledgements_until_key_update_ack(self) -> None:
        """A delayed pause response cannot be mistaken for completion of the new-key installation."""
        self.acknowledgements.put(ReceiverOutputMgmt.WAIT_FOR_SYNC)
        self.acknowledgements.put(ReceiverOutputMgmt.WAIT_FOR_SYNC)
        self.acknowledgements.put(ReceiverOutputMgmt.UPDATE_MASTER_KEY)
        self.backend.resume_receiver_output()
        self.assertTrue(self.acknowledgements.empty())
        self.assertEqual(self.management.get_nowait(), (ReceiverOutputMgmt.UPDATE_MASTER_KEY, self.replacement_key))

    def test_acknowledgement_timeout_keeps_original_deadline_after_stale_responses(self) -> None:
        """Repeated old pause acknowledgements cannot extend the key-update wait or produce a negative timeout."""
        acknowledgements = Mock(spec=Queue)
        acknowledgements.get.side_effect = [ReceiverOutputMgmt.WAIT_FOR_SYNC, ReceiverOutputMgmt.WAIT_FOR_SYNC, Empty()]
        self.queues.receiver_output_ack = cast('ProcessQueue[ReceiverOutputMgmt]', cast(object, acknowledgements))
        with patch('src.gui.receiver.backend_and_state.master_password_backend.time.monotonic',
                   side_effect=[100.0, 100.0, 105.0, 131.0]):
            with self.assertRaisesRegex(RuntimeError, 'did not acknowledge UPDATE_MASTER_KEY') as raised:
                self.backend.resume_receiver_output()
        self.assertEqual(acknowledgements.get.call_args_list, [call(timeout=30.0), call(timeout=25.0), call(timeout=0.0)])
        self.assertIsInstance(raised.exception.__cause__, Empty)

    def test_unexpected_acknowledgement_is_rejected_without_accepting_another_operation(self) -> None:
        """Only the expected protocol response, or a stale pause during resume, may be consumed."""
        for operation, signal in [(self.backend.pause_receiver_output, ReceiverOutputMgmt.UPDATE_MASTER_KEY),
                                  (self.backend.resume_receiver_output, 'unknown acknowledgement')]:
            with self.subTest(signal=signal):
                self.acknowledgements.put(cast(ReceiverOutputMgmt, signal))
                with self.assertRaisesRegex(RuntimeError, 'unexpected acknowledgement'):
                    operation()

    def test_success_stages_every_database_before_key_commit_and_migration(self) -> None:
        """The replacement key cannot activate while any database still lacks its staged encrypted copy."""
        progress = []
        output = io.StringIO()
        with redirect_stdout(output):
            self.backend.change_receiver_master_password('current secret', 'new secret', progress.append)
        self.assertEqual(output.getvalue(), '')
        self.master_key.authenticate_password.assert_called_once_with('current secret')
        self.assertEqual(self.master_key.create_replacement_key_from_password.call_args.args[0], 'new secret')
        self.assertEqual([invocation[0] for invocation in self.calls.mock_calls],
                         ['master_key.authenticate_password', 'master_key.create_replacement_key_from_password',
                          'master_key.stage_replacement_login',
                          *[f'{name}.rekey_to_temp_db' for name in self.databases],
                          'rekeying.commit', 'rekeying.complete', 'master_key.replace_database_data'])
        for database in self.databases.values():
            database.rekey_to_temp_db.assert_called_once_with(
                self.master_key, migration_id=self.rekeying.migration_id)
            database.migrate_to_rekeyed_db.assert_not_called()
        self.rekeying.commit.assert_called_once_with(8)
        self.rekeying.complete.assert_called_once_with(self.master_key.verify_rekeyed_database)
        self.master_key.replace_database_data.assert_called_once_with(login_already_promoted=True)
        self.assertEqual(progress, ['Deriving new master key t=1,m=2M,p=16 (1/3)...',
                                    *[f'Re-keying DB {number}/7' for number in range(1, 8)],
                                    'Activating re-keyed databases...'])

    def test_no_local_keyset_is_skipped_and_progress_callback_is_optional(self) -> None:
        """An uninitialized local-key database must not be serialized or migrated."""
        self.databases['local_key_db'].has_keyset = False
        self.backend.change_receiver_master_password('current secret', 'new secret')
        self.databases['local_key_db'].rekey_to_temp_db.assert_not_called()
        self.databases['local_key_db'].migrate_to_rekeyed_db.assert_not_called()
        for name in ('contact_list', 'key_store', 'group_list', 'settings', 'message_log', 'profiles'):
            self.databases[name].rekey_to_temp_db.assert_called_once_with(
                self.master_key, migration_id=self.rekeying.migration_id)
            self.databases[name].migrate_to_rekeyed_db.assert_not_called()
        self.rekeying.commit.assert_called_once_with(7)
        self.rekeying.complete.assert_called_once_with(self.master_key.verify_rekeyed_database)
        self.master_key.replace_database_data.assert_called_once_with(login_already_promoted=True)

    def test_invalid_current_password_prevents_derivation_and_all_database_writes(self) -> None:
        """Authentication failure cannot stage or activate replacement key material."""
        self.master_key.authenticate_password.return_value = False
        progress = Mock()
        with self.assertRaisesRegex(RuntimeError, 'Invalid current password'):
            self.backend.change_receiver_master_password('wrong', 'new secret', progress)
        self.assertEqual(self.calls.mock_calls, [call.master_key.authenticate_password('wrong')])
        progress.assert_not_called()

    def test_derivation_failure_never_stages_or_activates_database_changes(self) -> None:
        """A failed memory-hard KDF leaves every encrypted database untouched."""
        self.master_key.create_replacement_key_from_password.side_effect = OSError('KDF failed')
        with self.assertRaisesRegex(OSError, 'KDF failed'):
            self.backend.change_receiver_master_password('current secret', 'new secret')
        self.master_key.replace_database_data.assert_not_called()
        for database in self.databases.values():
            database.rekey_to_temp_db.assert_not_called()
            database.migrate_to_rekeyed_db.assert_not_called()

    def test_staging_failure_in_any_database_prevents_key_commit_and_every_migration(self) -> None:
        """Failure to stage profiles or local keys is as fatal as failure to stage contacts or logs."""
        names = list(self.databases)
        for failed_index, failed_name in enumerate(names):
            with self.subTest(database=failed_name):
                self.calls.reset_mock()
                for database in self.databases.values():
                    database.rekey_to_temp_db.side_effect = None
                self.databases[failed_name].rekey_to_temp_db.side_effect = OSError('staging failed')
                with self.assertRaisesRegex(OSError, 'staging failed'):
                    self.backend.change_receiver_master_password('current secret', 'new secret')
                self.master_key.replace_database_data.assert_not_called()
                for index, name in enumerate(names):
                    self.assertEqual(self.databases[name].rekey_to_temp_db.call_count, int(index <= failed_index))
                    self.databases[name].migrate_to_rekeyed_db.assert_not_called()

    def test_key_commit_failure_does_not_complete_any_staged_database(self) -> None:
        """Require startup recovery if committing the staged transaction fails."""
        error = OSError('key commit failed')
        self.rekeying.commit.side_effect = error
        with self.assertRaisesRegex(RekeyingError, 'Log in again') as raised:
            self.backend.change_receiver_master_password('current secret', 'new secret')
        self.assertIs(raised.exception.__cause__, error)
        self.rekeying.commit.assert_called_once_with(8)
        self.rekeying.complete.assert_not_called()
        self.master_key.replace_database_data.assert_not_called()
        for database in self.databases.values():
            database.rekey_to_temp_db.assert_called_once_with(
                self.master_key, migration_id=self.rekeying.migration_id)

    def test_activation_failures_require_recovery_before_login_key_replacement(self) -> None:
        """Preserve activation failures and stop the transaction at the failed step."""
        for operation in (self.rekeying.complete, self.master_key.replace_database_data):
            for error in (OSError('activation failed'), KeyboardInterrupt(), SystemExit()):
                with self.subTest(operation=operation, error=error):
                    self.calls.reset_mock()
                    operation.side_effect = error
                    with self.assertRaisesRegex(RekeyingError, 'Log in again') as raised:
                        self.backend.change_receiver_master_password('current secret', 'new secret')
                    self.assertIs(raised.exception.__cause__, error)
                    self.rekeying.commit.assert_called_once_with(8)
                    self.rekeying.complete.assert_called_once_with(self.master_key.verify_rekeyed_database)
                    if operation is self.rekeying.complete:
                        self.master_key.replace_database_data.assert_not_called()
                    else:
                        self.master_key.replace_database_data.assert_called_once_with(login_already_promoted=True)
                    operation.side_effect = None

    def test_pause_timeout_resumes_output_before_reporting_timeout(self) -> None:
        """Resolve a delayed pause before another password change can begin."""
        acknowledgements = Mock(spec=Queue)
        acknowledgements.get.side_effect = [Empty(), ReceiverOutputMgmt.WAIT_FOR_SYNC,
                                             ReceiverOutputMgmt.UPDATE_MASTER_KEY]
        self.queues.receiver_output_ack = cast('ProcessQueue[ReceiverOutputMgmt]', cast(object, acknowledgements))
        with self.assertRaisesRegex(RuntimeError, 'did not acknowledge WAIT_FOR_SYNC') as raised:
            self.backend.pause_receiver_output()
        self.assertIsInstance(raised.exception.__cause__, Empty)
        self.assertEqual(self.management.get_nowait(), (ReceiverOutputMgmt.WAIT_FOR_SYNC,))
        self.assertEqual(self.management.get_nowait(), (ReceiverOutputMgmt.UPDATE_MASTER_KEY, self.replacement_key))
        self.assertEqual(acknowledgements.get.call_count, 3)

    def test_pause_timeout_with_failed_resume_requires_worker_restart(self) -> None:
        """Keep output recovery failures visible rather than permitting another change."""
        acknowledgements = Mock(spec=Queue)
        acknowledgements.get.side_effect = Empty()
        self.queues.receiver_output_ack = cast('ProcessQueue[ReceiverOutputMgmt]', cast(object, acknowledgements))
        with self.assertRaisesRegex(RekeyingError, 'restart Receiver workers') as raised:
            self.backend.pause_receiver_output()
        self.assertIsInstance(raised.exception.__cause__, RuntimeError)
        self.assertEqual(acknowledgements.get.call_count, 2)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_derivation_progress_preserves_iterations_and_formats_kibibytes_and_mebibytes(self) -> None:
        """Small memory costs remain in K; MiB conversion uses the same rounding as the KDF report."""
        self.derivations = [(2, 512, 4, 1, 3), (3, 1024, 8, 2, 3), (4, 1536, 16, 3, 3)]
        self.databases['local_key_db'].has_keyset = False
        progress = []
        self.backend.change_receiver_master_password('current secret', 'new secret', progress.append)
        self.assertEqual(progress, ['Deriving new master key t=2,m=512K,p=4 (1/3)...',
                                    'Deriving new master key t=3,m=1M,p=8 (2/3)...',
                                    'Deriving new master key t=4,m=2M,p=16 (3/3)...',
                                    *[f'Re-keying DB {number}/6' for number in range(1, 7)],
                                    'Activating re-keyed databases...'])


if __name__ == '__main__':
    unittest.main()
