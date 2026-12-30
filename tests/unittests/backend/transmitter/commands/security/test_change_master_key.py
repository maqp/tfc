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

from queue import Queue
from types import SimpleNamespace
from typing import Any
from unittest.mock import call, Mock, patch

from src.backend.transmitter.commands.security.change_master_key import (
    MasterKeyManagementBackend,
    REKEY_ACK_TIMEOUT,
    REKEY_ACK_TIMEOUT_LOG,
    wait_for_key_db_ack,
    wait_for_key_db_halt,
    wait_for_log_writer_halt,
    wait_for_log_writer_key_update,
)
from src.common.exceptions import SoftError
from src.common.statics import KeyDBMgmt, LogWriterMgmt, RxCommand
from src.database.rekeying import RekeyingError


class Backend(MasterKeyManagementBackend):
    """Compose master-key management with observable database doubles."""

    settings        : Any
    queues          : Any
    contact_list    : Any
    group_list      : Any
    local_key_db    : Any
    master_key      : Any
    message_log     : Any
    onion_service   : Any
    pending_keys    : Any
    emoji_favorites : Any
    scheduled_messages : Any

    def __init__(self) -> None:
        self.settings        = Mock(traffic_masking=False)
        self.queues          = SimpleNamespace(key_store_mgmt=Queue(), log_writer_mgmt=Queue())
        self.contact_list    = Mock(name='contacts')
        self.group_list      = Mock(name='groups')
        self.local_key_db    = Mock(name='active-local-key')
        self.master_key      = Mock(name='master-key')
        self.message_log     = Mock(name='message-log')
        self.pending_keys    = Mock(name='pending-keys')
        self.emoji_favorites = Mock(name='emoji-favorites')
        self.scheduled_messages = Mock(name='scheduled-messages')
        self.onion_service   = Mock(name='onion-service')


class TestMasterKeyCommands(unittest.TestCase):
    """Test authentication and exact Receiver security commands."""

    def test_receiver_commands_have_exact_headers(self) -> None:
        """Queue password-change and lock commands without payload bytes."""
        backend = Backend()
        with patch('src.backend.transmitter.commands.security.change_master_key.queue_command') as queue:
            backend.queue_receiver_master_password_change()
            backend.queue_receiver_lock_screen()
        self.assertEqual([item.args[2].raw_bytes for item in queue.call_args_list],
                         [bytes(RxCommand.CH_MASTER_KEY), bytes(RxCommand.LOCK_SCREEN)])

    def test_authentication_delegates_without_printing_password_feedback(self) -> None:
        """Return the master-key verdict while suppressing its terminal output."""
        backend = Backend()

        def authenticate(password: str) -> bool:
            """Emit representative dependency output before returning its verdict."""
            print(password)
            return True

        backend.master_key.authenticate_password.side_effect = authenticate
        self.assertTrue(backend.authenticate_master_password('secret'))
        self.assertTrue(backend.authenticate_log_access('secret'))
        self.assertEqual(backend.master_key.authenticate_password.call_args_list,
                         [call('secret'), call('secret')])

    def test_masking_blocks_password_change_before_queueing(self) -> None:
        """Prevent a security command from disclosing user activity while masked."""
        backend = Backend()
        backend.settings.traffic_masking = True
        with patch('src.backend.transmitter.commands.security.change_master_key.queue_command') as queue, \
                self.assertRaisesRegex(SoftError, 'disabled during traffic masking'):
            backend.queue_receiver_master_password_change()
        queue.assert_not_called()


class TestTransmitterMasterKeyChange(unittest.TestCase):
    """Test authenticated two-phase database rekey coordination."""

    def test_invalid_password_stops_before_derivation_and_worker_halt(self) -> None:
        """Reject unauthenticated mutation without touching databases or queues."""
        backend = Backend()
        backend.master_key.authenticate_password.return_value = False

        with self.assertRaisesRegex(RuntimeError, 'Invalid current password'):
            backend._change_transmitter_master_password('wrong', 'new')

        backend.master_key.create_replacement_key_from_password.assert_not_called()

        self.assertTrue(backend.queues.key_store_mgmt.empty())
        self.assertTrue(backend.queues.log_writer_mgmt.empty())

    def test_rekeys_and_migrates_all_databases_in_security_order(self) -> None:
        """Stage login first, commit all DBs, then activate and synchronize workers."""
        backend = Backend()

        events   : list[object] = []
        progress : list[str]    = []

        key_store            = Mock(name='fresh-key-store')
        key_store_factory    = Mock(return_value=key_store)
        local_db             = Mock(name='fresh-local-key', has_keyset=True)
        replacement_local_db = Mock(name='replacement-local-key')
        local_factory        = Mock(side_effect=[local_db, replacement_local_db])

        backend.master_key.authenticate_password.return_value = True
        backend.master_key.create_replacement_key_from_password.side_effect = (
            lambda password, callback: (events.append(('derive', password)), callback(3, 2048, 2, 1, 2),
                                        callback(1, 1, 1, 2, 2)))

        rekeying = Mock(migration_id='a' * 32)

        def stage_login() -> Mock:
            """Record staging the replacement verifier before pausing workers."""
            events.append('stage-login')
            return rekeying

        backend.master_key.stage_replacement_login.side_effect = stage_login
        rekeying.commit.side_effect = lambda count: events.append(('commit', count))

        def complete(verify_file: object) -> None:
            """Require the master-key verifier before recording database promotion."""
            self.assertIs(verify_file, backend.master_key.verify_rekeyed_database)
            events.append('migrate')

        rekeying.complete.side_effect = complete

        for database in (backend.contact_list, backend.group_list, backend.message_log,
                         key_store, local_db, backend.pending_keys, backend.emoji_favorites, backend.settings,
                         backend.onion_service, backend.onion_service.buffer_key_db, backend.scheduled_messages):
            def stage(master       : object,
                      *,
                      migration_id : str,
                      db           : Mock = database,
                      ) -> None:
                """Require every replacement to belong to the same migration."""
                self.assertEqual(migration_id, rekeying.migration_id)
                events.append(('rekey', db, master))

            database.rekey_to_temp_db.side_effect = stage

        backend.master_key.replace_database_data.side_effect = (
            lambda *, login_already_promoted: events.append('activate'))

        backend.master_key.update_sender_key.side_effect = lambda queues: events.append(('update', queues))

        backend._change_transmitter_master_password(
            'current',
            'new',
            progress.append,
            key_store_factory      = key_store_factory,
            local_key_db_factory   = local_factory,
            wait_key_store_halt    = lambda queues: events.append(('key-halt',   queues)),
            wait_log_writer_halt   = lambda queues: events.append(('log-halt',   queues)),
            wait_key_store_update  = lambda queues: events.append(('key-update', queues)),
            wait_log_writer_update = lambda queues: events.append(('log-update', queues)))

        self.assertEqual(backend.queues.key_store_mgmt.get_nowait(), (KeyDBMgmt.WAIT_FOR_SYNC,))
        self.assertEqual(backend.queues.log_writer_mgmt.get_nowait(), (LogWriterMgmt.WAIT_FOR_SYNC,))
        self.assertEqual(progress, ['Deriving new master key t=3,m=2M,p=2 (1/2)...',
                                    'Deriving new master key t=1,m=1K,p=1 (2/2)...',
                                    'Synchronizing Transmitter database workers...',
                                    *(f'Re-keying DB {number}/11' for number in range(1, 12)),
                                    'Activating re-keyed databases...',
                                    'Updating Transmitter database workers...'])
        key_store_factory.assert_called_once_with(backend.master_key, backend.settings, backend.onion_service.profiles)
        self.assertEqual(local_factory.call_args_list,
                         [call(backend.master_key, backend.settings), call(backend.master_key, backend.settings)])
        activate_index = events.index('activate')
        self.assertLess(events.index('stage-login'), events.index(('key-halt', backend.queues)))
        self.assertTrue(all(events.index(('rekey', database, backend.master_key)) < activate_index
                            for database in (backend.contact_list, backend.group_list, backend.message_log,
                                             key_store, local_db, backend.pending_keys, backend.emoji_favorites, backend.settings,
                                             backend.onion_service, backend.onion_service.buffer_key_db,
                                             backend.scheduled_messages)))
        last_rekey = max(events.index(('rekey', database, backend.master_key))
                         for database in (backend.contact_list, key_store, backend.pending_keys, backend.emoji_favorites,
                                          backend.group_list, backend.settings, backend.onion_service,
                                          backend.message_log, local_db, backend.onion_service.buffer_key_db,
                                          backend.scheduled_messages))
        self.assertLess(last_rekey, events.index(('commit', 12)))
        self.assertLess(events.index(('commit', 12)), events.index('migrate'))
        self.assertLess(events.index('migrate'), activate_index)
        backend.master_key.replace_database_data.assert_called_once_with(login_already_promoted=True)
        self.assertIs(backend.local_key_db, replacement_local_db)
        self.assertEqual(events[-4:], [('update', backend.queues), ('key-update', backend.queues),
                                      ('key-update', backend.queues), ('log-update', backend.queues)])

    def test_worker_halt_failure_requires_restart_and_preserves_cause(self) -> None:
        """Stop rekeying and retain the failure when a worker cannot halt safely."""
        for failure in (RuntimeError('halt failed'), KeyboardInterrupt(), SystemExit()):
            backend = Backend()
            backend.master_key.authenticate_password.return_value = True

            halt_keys = Mock(side_effect=failure)
            halt_log  = Mock()
            key_store = Mock()
            local_db  = Mock()

            with self.subTest(failure=type(failure)), self.assertRaisesRegex(RekeyingError, 'restart Transmitter') as raised:
                backend._change_transmitter_master_password('current', 'new',
                                                            key_store_factory    = key_store,
                                                            local_key_db_factory = local_db,
                                                            wait_key_store_halt  = halt_keys,
                                                            wait_log_writer_halt = halt_log)

            self.assertIs(raised.exception.__cause__, failure)
            halt_keys.assert_called_once_with(backend.queues)
            halt_log.assert_not_called()
            key_store.assert_not_called()
            local_db.assert_not_called()
            backend.contact_list.rekey_to_temp_db.assert_not_called()
            backend.master_key.stage_replacement_login.return_value.commit.assert_not_called()
            backend.master_key.replace_database_data.assert_not_called()
            backend.master_key.update_sender_key.assert_not_called()
            self.assertEqual(backend.queues.key_store_mgmt.get_nowait(), (KeyDBMgmt.WAIT_FOR_SYNC,))
            self.assertTrue(backend.queues.log_writer_mgmt.empty())

    def test_absent_local_key_skips_its_rekey_migration_and_reopen(self) -> None:
        """Leave the active empty LocalKeyDB handle unchanged during rekey."""
        backend   = Backend()
        original  = backend.local_key_db
        key_store = Mock()
        local_db  = Mock(has_keyset=False)
        backend.master_key.authenticate_password.return_value = True
        with patch('src.backend.transmitter.commands.security.change_master_key.KeyStore', return_value=key_store), \
                patch('src.backend.transmitter.commands.security.change_master_key.LocalKeyDB', return_value=local_db) as factory, \
                patch('src.backend.transmitter.commands.security.change_master_key.wait_for_key_db_halt'), \
                patch('src.backend.transmitter.commands.security.change_master_key.wait_for_log_writer_halt'), \
                patch('src.backend.transmitter.commands.security.change_master_key.wait_for_key_db_ack'), \
                patch('src.backend.transmitter.commands.security.change_master_key.wait_for_log_writer_key_update'):
            backend._change_transmitter_master_password('current', 'new')
        local_db.rekey_to_temp_db.assert_not_called()
        local_db.migrate_to_rekeyed_db.assert_not_called()
        self.assertEqual(factory.call_count, 1)
        self.assertIs(backend.local_key_db, original)


class TestWorkerAcknowledgements(unittest.TestCase):
    """Test bounded polling outcomes and exact worker signals."""

    def test_waiters_accept_expected_signals_after_polling(self) -> None:
        """Poll empty queues, then consume their exact synchronization records."""
        cases = [(wait_for_key_db_halt,           'key_mgmt_ack',   (KeyDBMgmt.RELEASE_WAIT,)),
                 (wait_for_key_db_ack,            'key_mgmt_ack',   (KeyDBMgmt.UPDATE_MASTER_KEY, b'key')),
                 (wait_for_log_writer_halt,       'log_writer_ack', LogWriterMgmt.RELEASE_WAIT),
                 (wait_for_log_writer_key_update, 'log_writer_ack', LogWriterMgmt.UPDATE_MASTER_KEY)]
        for waiter, name, signal in cases:
            queue  = Queue()
            queues = SimpleNamespace(**{name: queue})
            with self.subTest(waiter=waiter), \
                    patch('src.backend.transmitter.commands.security.change_master_key.time.sleep',
                          side_effect=lambda _delay: queue.put(signal)) as sleep:
                waiter(queues)
            sleep.assert_called_once_with(0.001)
            self.assertTrue(queue.empty())

    def test_waiters_reject_wrong_or_malformed_signals(self) -> None:
        """Refuse to release rekey coordination on another worker message."""
        cases = [(wait_for_key_db_halt,           'key_mgmt_ack',   (KeyDBMgmt.UPDATE_MASTER_KEY,),   'Key database returned wrong signal'),
                 (wait_for_key_db_ack,            'key_mgmt_ack',   (KeyDBMgmt.UPDATE_MASTER_KEY,),   'Key database returned wrong signal'),
                 (wait_for_key_db_ack,            'key_mgmt_ack',   (KeyDBMgmt.RELEASE_WAIT, b'key'), 'Key database returned wrong signal'),
                 (wait_for_log_writer_halt,       'log_writer_ack', LogWriterMgmt.WAIT_FOR_SYNC,     'Log writer returned wrong signal'),
                 (wait_for_log_writer_key_update, 'log_writer_ack', LogWriterMgmt.RELEASE_WAIT,      'Log writer returned wrong signal')]
        for waiter, name, signal, message in cases:
            queue = Queue()
            queue.put(signal)
            with self.subTest(waiter=waiter, signal=signal), self.assertRaisesRegex(SoftError, message):
                waiter(SimpleNamespace(**{name: queue}))

    def test_waiters_time_out_at_their_deadlines_without_consuming_signals(self) -> None:
        """Bound missing acknowledgments and allow the log rekey its longer timeout."""
        cases = [(wait_for_key_db_halt,           'key_mgmt_ack',   REKEY_ACK_TIMEOUT,
                  'Key database did not acknowledge its halt'),
                 (wait_for_key_db_ack,            'key_mgmt_ack',   REKEY_ACK_TIMEOUT,
                  'Sender key database did not acknowledge its replacement key'),
                 (wait_for_log_writer_halt,       'log_writer_ack', REKEY_ACK_TIMEOUT,
                  'Log writer did not acknowledge its halt'),
                 (wait_for_log_writer_key_update, 'log_writer_ack', REKEY_ACK_TIMEOUT_LOG,
                  'Log writer did not acknowledge its replacement key')]
        for waiter, name, timeout, message in cases:
            queue = Mock()
            queue.qsize.return_value = 0

            queues = Mock(**{name: queue})
            with self.subTest(waiter=waiter), \
                    patch('src.backend.transmitter.commands.security.change_master_key.time.monotonic',
                          side_effect=[100.0, 100.0 + timeout - 1, 100.0 + timeout]), \
                    patch('src.backend.transmitter.commands.security.change_master_key.time.sleep') as sleep, \
                    self.assertRaisesRegex(RuntimeError, message):
                waiter(queues)
            sleep.assert_called_once_with(0.001)
            queue.get.assert_not_called()


if __name__ == '__main__':
    unittest.main()
