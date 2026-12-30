"""Test Receiver backend assembly and process-local session state isolation.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from contextlib import ExitStack
from multiprocessing import Process
from typing import cast
from unittest.mock import call, Mock, patch

from src.common.crypto.keys.key_set import KeySet
from src.common.crypto.keys.keys_symmetric import HeaderKeyUser
from src.common.entities.contact import Contact
from src.common.entities.window_uid import WindowUID
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsTCB
from src.common.queues import RxQueue
from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, IntLocalTestProfile
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.database_state import ReceiverDatabaseBundle, ReceiverDatabaseState
from src.gui.receiver.backend_and_state.process_runtime import ReceiverRuntimeBundle
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverBackend(unittest.TestCase):
    """Exercise the real backend constructor while mocking database/runtime opening boundaries."""

    def setUp(self) -> None:
        """Prepare two completely distinct database/runtime bundles and authenticated keys."""
        self.arguments = [LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(True),
                                             BoolDataDiodeSockets(False), BoolQubes(False),
                                             local_test_profile=IntLocalTestProfile(profile)) for profile in (17, 18)]
        self.keys = [Mock(spec=MasterKey) for _ in range(2)]
        self.databases = [ReceiverDatabaseBundle(settings=Mock(spec=Settings), contact_list=Mock(spec=ContactList),
                                                 key_store=Mock(spec=KeyStore), local_key_db=Mock(spec=LocalKeyDB),
                                                 group_list=Mock(spec=GroupList), message_log=Mock(spec=MessageLog),
                                                 profiles=Mock(spec=ProfileDirectory)) for _ in range(2)]
        self.workers = [[Mock(spec=Process) for _ in range(3)] for _ in range(2)]
        self.runtimes = [ReceiverRuntimeBundle(queues=Mock(spec=RxQueue), gateway=Mock(spec=Gateway),
                                               process_list=cast(list[Process], cast(object, workers)))
                         for workers in self.workers]
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.open_databases = stack.enter_context(patch.object(ReceiverBackend,
                                                               ReceiverBackend._open_receiver_database_state.__name__,
                                                               side_effect=self.databases))
        self.create_runtime = stack.enter_context(patch.object(ReceiverBackend,
                                                               ReceiverBackend._create_process_runtime.__name__,
                                                               side_effect=self.runtimes))
        self.calls = Mock()
        self.calls.attach_mock(self.open_databases, 'databases')
        self.calls.attach_mock(self.create_runtime, 'runtime')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_create_opens_database_bundle_then_binds_runtime_to_same_authenticated_state(self) -> None:
        """Every worker and GUI operation must use the same session's key, databases and launch profile."""
        arguments, key, databases, runtime = self.arguments[0], self.keys[0], self.databases[0], self.runtimes[0]
        backend = ReceiverBackend.create(arguments, key)
        self.assertEqual(self.calls.mock_calls,
                         [call.databases(key, arguments),
                          call.runtime(arguments, databases.settings, databases.contact_list, databases.key_store,
                                       databases.local_key_db, databases.group_list, key, databases.message_log, databases.profiles)])
        self.assertIsInstance(backend, ReceiverBackend)
        self.assertIs(backend.launch_arguments, arguments)
        self.assertIs(backend.master_key, key)
        for field in ('settings', 'contact_list', 'key_store', 'local_key_db', 'group_list', 'message_log', 'profiles'):
            with self.subTest(database=field):
                self.assertIs(getattr(backend, field), getattr(databases, field))
        self.assertIs(backend.queues, runtime.queues)
        self.assertIs(backend.gateway, runtime.gateway)
        self.assertIs(backend.process_list, runtime.process_list)
        for process in self.workers[0]:
            process.start.assert_not_called()

    def test_new_sessions_do_not_share_databases_runtime_or_local_key_and_psk_bookkeeping(self) -> None:
        """A prior session's discarded datagrams and imported-contact flags cannot carry into a fresh login."""
        first = ReceiverBackend.create(self.arguments[0], self.keys[0])
        second = ReceiverBackend.create(self.arguments[1], self.keys[1])
        for index, backend in enumerate((first, second)):
            self.assertIs(backend.master_key, self.keys[index])
            self.assertIs(backend.launch_arguments, self.arguments[index])
            self.assertIs(backend.contact_list, self.databases[index].contact_list)
            self.assertIs(backend.profiles, self.databases[index].profiles)
            self.assertIs(backend.process_list, self.runtimes[index].process_list)
            self.assertIs(backend.queues, self.runtimes[index].queues)
        self.assertIsNot(first.local_key_datagram_cache, second.local_key_datagram_cache)
        self.assertIsNot(first._imported_contact_psks, second._imported_contact_psks)
        contact = create_contact(profile_pub_key=nick_to_profile_pub_key('Work'))
        uid = WindowUID.for_contact(contact)
        first._imported_contact_psks.add(uid)
        first.local_key_datagram_cache.datagram_hashes.add(b'\x01' * 32)
        self.assertEqual(first._imported_contact_psks, {uid})
        self.assertEqual(second._imported_contact_psks, set())
        self.assertEqual(second.local_key_datagram_cache.buffer, {})
        self.assertEqual(second.local_key_datagram_cache.lkpk_hashes, set())
        self.assertEqual(second.local_key_datagram_cache.datagram_hashes, set())

    def test_reload_without_import_guards_forwards_local_key_option_without_scanning_keysets(self) -> None:
        """Reload durable state without comparing keys when no PSK import needs guarding."""
        backend = ReceiverBackend.create(self.arguments[0], self.keys[0])

        for include_local_key in (False, True):
            with self.subTest(include_local_key=include_local_key):
                with (patch.object(ReceiverDatabaseState, 'reload_database_state') as reload_state,
                      patch.object(backend.key_store, 'get_keysets_for_profile') as scan_keys,
                      patch.object(backend.profiles, 'profile_pub_keys') as scan_profiles):
                    backend.reload_database_state(include_local_key=include_local_key)
                reload_state.assert_called_once_with(backend, include_local_key=include_local_key)
                self.assertEqual(backend._imported_contact_psks, set())
                scan_keys.assert_not_called()
                scan_profiles.assert_not_called()

    def test_reload_retains_only_import_guards_with_unchanged_profile_contact_header_keys(self) -> None:
        """Allow new PSK exchanges after key replacement or removal while retaining unchanged imports."""
        backend = ReceiverBackend.create(self.arguments[0], self.keys[0])

        work    = nick_to_profile_pub_key('Work')
        family  = nick_to_profile_pub_key('Family')
        deleted = nick_to_profile_pub_key('Deleted')

        unchanged = create_contact(profile_pub_key=work)
        changed   = create_contact(profile_pub_key=family)
        removed   = create_contact('Bob', profile_pub_key=work)
        added     = create_contact('Carol', profile_pub_key=work)
        unguarded = create_contact('Bob', profile_pub_key=family)

        deleted_contact = create_contact(profile_pub_key=deleted)

        def keyset(contact: Contact, header: bytes) -> Mock:
            """Build a database keyset boundary with a real outgoing header key."""
            return Mock(spec=KeySet, onion_pub_key_contact=contact.onion_pub_key, tx_hk=HeaderKeyUser(header))

        previous_keys = {
            work: [keyset(unchanged, b'a' * 32), keyset(removed, b'a' * 32)],
            family: [keyset(changed, b'a' * 32), keyset(unguarded, b'a' * 32)],
            deleted: [keyset(deleted_contact, b'a' * 32)],
        }
        reloaded_keys = {
            work: [keyset(unchanged, b'a' * 32), keyset(added, b'a' * 32)],
            family: [keyset(changed, b'b' * 32), keyset(unguarded, b'a' * 32)],
        }
        previous_profiles = Mock(spec=ProfileDirectory)
        previous_profiles.profile_pub_keys.return_value = tuple(previous_keys)
        previous_key_store = Mock(spec=KeyStore)
        previous_key_store.get_keysets_for_profile.side_effect = previous_keys.__getitem__

        backend.profiles  = previous_profiles
        backend.key_store = previous_key_store

        profiles = Mock(spec=ProfileDirectory)
        profiles.profile_pub_keys.return_value = tuple(reloaded_keys)
        key_store = Mock(spec=KeyStore)
        key_store.get_keysets_for_profile.side_effect = reloaded_keys.__getitem__

        guards = {WindowUID.for_contact(contact) for contact in (unchanged, changed, removed, added, deleted_contact)}
        backend._imported_contact_psks.update(guards)

        def reload_state(reloaded_backend: ReceiverBackend, *, include_local_key: bool = False) -> None:
            """Publish the replacement databases while preserving process-local import guards."""
            self.assertIs(reloaded_backend, backend)
            self.assertTrue(include_local_key)
            reloaded_backend.profiles  = profiles
            reloaded_backend.key_store = key_store

        with patch.object(ReceiverDatabaseState, 'reload_database_state', side_effect=reload_state) as reload:
            backend.reload_database_state(include_local_key=True)

        reload.assert_called_once_with(backend, include_local_key=True)
        self.assertIs(backend.profiles, profiles)
        self.assertIs(backend.key_store, key_store)
        self.assertEqual(backend._imported_contact_psks, {WindowUID.for_contact(unchanged)})
        self.assertEqual(key_store.get_keysets_for_profile.call_args_list, [call(work), call(family)])
        self.assertEqual(previous_key_store.get_keysets_for_profile.call_args_list,
                         [call(work), call(family), call(deleted)])

    def test_database_open_failure_never_creates_runtime(self) -> None:
        """An inaccessible encrypted database cannot create workers against incomplete state."""
        self.open_databases.side_effect = OSError('database unavailable')
        with self.assertRaisesRegex(OSError, 'database unavailable'):
            ReceiverBackend.create(self.arguments[0], self.keys[0])
        self.create_runtime.assert_not_called()

    def test_failed_runtime_creation_raises_an_error_before_starting_workers(self) -> None:
        """Gateway/process construction errors remain available to shell startup recovery."""
        self.create_runtime.side_effect = OSError('gateway unavailable')
        with self.assertRaisesRegex(OSError, 'gateway unavailable'):
            ReceiverBackend.create(self.arguments[0], self.keys[0])
        self.open_databases.assert_called_once_with(self.keys[0], self.arguments[0])
        self.assertEqual(self.create_runtime.call_count, 1)
        for workers in self.workers:
            for process in workers:
                process.start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
