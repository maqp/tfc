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

import multiprocessing
import queue
import signal
import unittest

from multiprocessing.queues import Queue as ProcessQueue
from types import FrameType, SimpleNamespace
from typing import Callable, cast, Optional as O
from unittest import mock

from src.backend.relay.process_client import fail_group_member_requests, process_client, process_group_member_requests
from src.common.exceptions import SoftError, ValidationError
from src.common.queues import RelayQueue
from src.common.statics import Delay
from src.common.types_custom import BoolIsOnline, BoolUnitTesting, FloatCheckDelay, IntPortNumberTor, StrURLToken
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class TestProcessClient(unittest.TestCase):
    """Test polling, authentication state, retries, and route isolation."""

    def setUp(self) -> None:
        """Create typed identities and lightweight process dependencies."""
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')
        self.queues  = mock.Mock(spec=RelayQueue)
        self.gateway = mock.sentinel.gateway
        self.session = SimpleNamespace(proxies={})

    def test_rejects_client_without_local_profile(self) -> None:
        """Require profile ownership before creating network state."""
        with self.assertRaisesRegex(ValidationError, 'requires a local profile'):
            process_client(self.queues,
                           self.gateway,
                           None,
                           self.contact,
                           mock.sentinel.private_key,
                           IntPortNumberTor(9050),
                           mock.sentinel.buffer_key)

    def test_termination_finishes_the_in_flight_message_batch(self) -> None:
        """A drained server response must reach Receiver before client replacement."""
        context = multiprocessing.get_context('fork')
        status_reader, status_writer = context.Pipe(duplex=False)
        release_reader, release_writer = context.Pipe(duplex=False)
        for connection in (status_reader, status_writer, release_reader, release_writer):
            self.addCleanup(connection.close)

        def client() -> None:
            """Run a client whose in-flight response waits for the parent to release it."""
            def batch(*args          : object,
                      migration_only : bool,
                      delete_tokens  : dict[str, bytes],
                      ) -> None:
                """Acknowledge retirement and deliver the response before ending the cycle."""
                self.assertEqual(delete_tokens, {})
                assert not migration_only
                shutdown_handler = signal.getsignal(signal.SIGTERM)

                def acknowledge_shutdown(signum: int, frame: O[FrameType]) -> None:
                    """Notify the parent after the client handles its termination signal."""
                    handler = shutdown_handler
                    if callable(handler):
                        handler(signum, frame)
                    else:
                        raise AssertionError('The client did not install its SIGTERM handler')
                    status_writer.send('shutdown requested')

                signal.signal(signal.SIGTERM, acknowledge_shutdown)
                status_writer.send('entered')
                if not release_reader.poll(5):
                    raise AssertionError('The test did not release the drained response')
                release_reader.recv()
                status_writer.send('delivered')
                cast(Callable[[], None], args[-1])()

            with (mock.patch('src.backend.relay.process_client.requests.session', return_value=self.session),
                  mock.patch('src.backend.relay.process_client.queue_relay_gui_log'),
                  mock.patch('src.backend.relay.process_client.load_url_token_public_key', return_value=mock.sentinel.public_key),
                  mock.patch('src.backend.relay.process_client.update_url_token', return_value=(StrURLToken('token'), mock.sentinel.public_key)),
                  mock.patch('src.backend.relay.process_client.show_contact_status', return_value=(BoolIsOnline(True), FloatCheckDelay(0))),
                  mock.patch('src.backend.relay.process_client.load_message_batch', side_effect=batch),
                  mock.patch('src.backend.relay.process_client.process_group_member_requests'),
                  mock.patch('src.backend.relay.process_client.time.sleep')):
                process_client(self.queues, self.gateway, None, self.contact,
                               mock.sentinel.private_key, IntPortNumberTor(9050),
                               mock.sentinel.buffer_key, local_profile_id=self.profile)

        process = context.Process(target=client)
        self.addCleanup(process.close)

        def cleanup() -> None:
            """Stop and reap the client even when a test assertion fails."""
            if process.is_alive():
                process.terminate()
                process.join(timeout=2)
            if process.is_alive():
                process.kill()
            process.join(timeout=2)

        self.addCleanup(cleanup)
        process.start()
        self.assertTrue(status_reader.poll(5), 'The client never began reading its response')
        self.assertEqual(status_reader.recv(), 'entered')
        process.terminate()
        self.assertTrue(status_reader.poll(5), 'The client did not acknowledge retirement')
        self.assertEqual(status_reader.recv(), 'shutdown requested')
        release_writer.send(None)
        process.join(timeout=5)
        self.assertEqual(process.exitcode, 0, 'Client replacement interrupted its response')
        self.assertTrue(status_reader.poll(5), 'The drained message batch never reached Receiver')
        self.assertEqual(status_reader.recv(), 'delivered')

    def test_local_e2e_client_skips_socks_proxy(self) -> None:
        """Use the loopback session without installing Tor SOCKS credentials."""
        token = StrURLToken('local-token')
        public_key = mock.sentinel.public_key
        session = SimpleNamespace(proxies={})

        def authenticate(*args          : object,
                         migration_only : bool,
                         delete_tokens  : dict[str, bytes],
                         ) -> None:
            """Mark the simulated response as authenticated for one polling cycle."""
            self.assertEqual(delete_tokens, {})
            assert not migration_only
            cast(Callable[[], None], args[-1])()

        with (mock.patch('src.backend.relay.process_client.LocalE2ESession', return_value=session) as local_session,
              mock.patch('src.backend.relay.process_client.requests.session') as tor_session,
              mock.patch('src.backend.relay.process_client.queue_relay_gui_log'),
              mock.patch('src.backend.relay.process_client.load_url_token_public_key', return_value=public_key),
              mock.patch('src.backend.relay.process_client.update_url_token', return_value=(token, public_key)),
              mock.patch('src.backend.relay.process_client.show_contact_status',
                         return_value=(BoolIsOnline(True), FloatCheckDelay(1))),
              mock.patch('src.backend.relay.process_client.load_message_batch', side_effect=authenticate),
              mock.patch('src.backend.relay.process_client.process_group_member_requests'),
              mock.patch('src.backend.relay.process_client.time.sleep'),
              mock.patch('src.backend.relay.process_client.random.SystemRandom') as random_type):
            random_type.return_value.normalvariate.return_value = 0
            process_client(self.queues, self.gateway, None, self.contact,
                           mock.sentinel.private_key, IntPortNumberTor(9050),
                           mock.sentinel.buffer_key, BoolUnitTesting(True),
                           local_profile_id=self.profile, socks_username='user',
                           socks_password='password', e2e_test_port_number=19051)

        local_session.assert_called_once_with(19051)
        tor_session.assert_not_called()
        self.assertEqual(session.proxies, {})

    def test_migration_only_client_skips_group_member_requests(self) -> None:
        """Pass confirmation mode through and leave group refreshes queued."""
        token      = StrURLToken('migration-token')
        public_key = mock.sentinel.public_key

        def authenticate(*args          : object,
                         migration_only : bool,
                         delete_tokens  : dict[str, bytes],
                         ) -> None:
            """Authenticate one response from the migration confirmation endpoint."""
            self.assertEqual(delete_tokens, {})
            self.assertTrue(migration_only)
            callback = cast(Callable[[], None], args[-1])
            callback()

        with (mock.patch('src.backend.relay.process_client.requests.session', return_value=self.session),
              mock.patch('src.backend.relay.process_client.queue_relay_gui_log'),
              mock.patch('src.backend.relay.process_client.load_url_token_public_key', return_value=public_key),
              mock.patch('src.backend.relay.process_client.update_url_token', return_value=(token, public_key)),
              mock.patch('src.backend.relay.process_client.show_contact_status',
                         return_value=(BoolIsOnline(True), FloatCheckDelay(1))) as status,
              mock.patch('src.backend.relay.process_client.load_message_batch', side_effect=authenticate) as batch,
              mock.patch('src.backend.relay.process_client.process_group_member_requests') as groups,
              mock.patch('src.backend.relay.process_client.time.sleep'),
              mock.patch('src.backend.relay.process_client.random.SystemRandom') as random_type):
            random_type.return_value.normalvariate.return_value = 0
            process_client(self.queues, self.gateway, None, self.contact,
                           mock.sentinel.private_key, IntPortNumberTor(9050),
                           mock.sentinel.buffer_key, BoolUnitTesting(True),
                           group_member_request_queue = mock.sentinel.group_queue,
                           local_profile_id           = self.profile,
                           migration_only             = True)

        batch.assert_called_once()
        self.assertEqual(batch.call_args.kwargs, {'migration_only': True, 'delete_tokens': {}})
        status.assert_called_once_with(self.contact, True, FloatCheckDelay(Delay.RELAY_CLIENT_MIN_DELAY.value),
                                       BoolIsOnline(False), self.queues, self.profile)
        groups.assert_not_called()

    def test_migration_retries_preserve_pending_group_refreshes(self) -> None:
        """Keep ordinary group refreshes queued through every failed migration handshake."""
        for failure in ('public-key', 'token', 'unauthenticated', 'soft-error'):
            with self.subTest(failure=failure):
                requests = mock.Mock(wraps=queue.Queue[str]())
                requests.put('group-a')

                public_key = None if failure == 'public-key' else mock.sentinel.public_key
                token      = None if failure == 'token' else StrURLToken('migration-token')

                with (mock.patch('src.backend.relay.process_client.requests.session', return_value=self.session),
                      mock.patch('src.backend.relay.process_client.queue_relay_gui_log'),
                      mock.patch('src.backend.relay.process_client.load_url_token_public_key', return_value=public_key),
                      mock.patch('src.backend.relay.process_client.update_url_token', return_value=(token, public_key)),
                      mock.patch('src.backend.relay.process_client.show_contact_status',
                                 return_value=(BoolIsOnline(False), FloatCheckDelay(1))) as status,
                      mock.patch('src.backend.relay.process_client.load_message_batch',
                                 side_effect=SoftError('handshake failed') if failure == 'soft-error' else None) as batch,
                      mock.patch('src.backend.relay.process_client.fail_group_member_requests') as fail_groups,
                      mock.patch('src.backend.relay.process_client.process_group_member_requests') as groups,
                      mock.patch('src.backend.relay.process_client.time.sleep',
                                 side_effect=(None, RuntimeError('stop retry')))):
                    with self.assertRaisesRegex(RuntimeError, 'stop retry'):
                        process_client(self.queues, self.gateway, None, self.contact,
                                       mock.sentinel.private_key, IntPortNumberTor(9050),
                                       mock.sentinel.buffer_key, BoolUnitTesting(True),
                                       group_member_request_queue = cast('ProcessQueue[str]', cast(object, requests)),
                                       local_profile_id           = self.profile,
                                       migration_only             = True)

                status.assert_called_once_with(self.contact, False, FloatCheckDelay(Delay.RELAY_CLIENT_MIN_DELAY.value),
                                               BoolIsOnline(False), self.queues, self.profile)
                self.assertEqual(batch.call_count, int(failure in ('unauthenticated', 'soft-error')))
                if batch.called:
                    self.assertEqual(batch.call_args.kwargs, {'migration_only': True, 'delete_tokens': {}})
                fail_groups.assert_not_called()
                groups.assert_not_called()
                requests.get_nowait.assert_not_called()
                self.assertEqual(requests.get_nowait(), 'group-a')
                self.assertTrue(requests.empty())

    def test_shutdown_stops_work_at_each_retirement_boundary(self) -> None:
        """Retire after polling, response delivery, or retry delay and restore SIGTERM."""
        for shutdown_stage in ('poll', 'batch', 'delay'):
            with self.subTest(shutdown_stage=shutdown_stage):
                previous_handler = signal.getsignal(signal.SIGTERM)
                sleep_count = 0

                def request_shutdown() -> None:
                    """Invoke the installed handler without sending an OS signal."""
                    handler = signal.getsignal(signal.SIGTERM)
                    self.assertTrue(callable(handler))
                    if callable(handler):
                        handler(signal.SIGTERM, None)

                def sleep(_delay: float) -> None:
                    """Request retirement at the selected polling or retry boundary."""
                    nonlocal sleep_count
                    sleep_count += 1
                    if ((shutdown_stage == 'poll' and sleep_count == 1)
                            or (shutdown_stage == 'delay' and sleep_count == 2)):
                        request_shutdown()

                def load_batch(*args          : object,
                               migration_only : bool,
                               delete_tokens  : dict[str, bytes],
                               ) -> None:
                    """Authenticate the response and optionally retire after delivery."""
                    self.assertEqual(delete_tokens, {})
                    assert not migration_only
                    cast(Callable[[], None], args[-1])()
                    if shutdown_stage == 'batch':
                        request_shutdown()

                with (mock.patch('src.backend.relay.process_client.requests.session', return_value=self.session),
                      mock.patch('src.backend.relay.process_client.queue_relay_gui_log'),
                      mock.patch('src.backend.relay.process_client.load_url_token_public_key',
                                 return_value=mock.sentinel.public_key) as public_key,
                      mock.patch('src.backend.relay.process_client.update_url_token',
                                 return_value=(StrURLToken('token'), mock.sentinel.public_key)),
                      mock.patch('src.backend.relay.process_client.show_contact_status',
                                 return_value=(BoolIsOnline(True), FloatCheckDelay(0))),
                      mock.patch('src.backend.relay.process_client.load_message_batch', side_effect=load_batch) as batch,
                      mock.patch('src.backend.relay.process_client.process_group_member_requests') as groups,
                      mock.patch('src.backend.relay.process_client.time.sleep', side_effect=sleep)):
                    process_client(self.queues, self.gateway, None, self.contact,
                                   mock.sentinel.private_key, IntPortNumberTor(9050),
                                   mock.sentinel.buffer_key, local_profile_id=self.profile)

                self.assertEqual(signal.getsignal(signal.SIGTERM), previous_handler)
                self.assertEqual(sleep_count, 2 if shutdown_stage == 'delay' else 1)
                if shutdown_stage == 'poll':
                    public_key.assert_not_called()
                    batch.assert_not_called()
                else:
                    public_key.assert_called_once()
                    batch.assert_called_once()
                if shutdown_stage == 'delay':
                    groups.assert_called_once()
                else:
                    groups.assert_not_called()

    def test_authenticated_response_announces_online_once_and_processes_group_requests(self) -> None:
        """Bind explicit SOCKS credentials and announce online before authenticated records."""
        token      = StrURLToken('shared-token')
        public_key = mock.sentinel.public_key
        status_calls: list[bool] = []
        observed_status_counts: list[int] = []

        def show_status(_contact, online, _delay, _is_online, _queues, _profile):
            """Record the requested online state and return deterministic timing."""
            status_calls.append(bool(online))
            return BoolIsOnline(online), FloatCheckDelay(2.0)

        def load_batch(*args          : object,
                       migration_only : bool,
                       delete_tokens  : dict[str, bytes],
                       ) -> None:
            """Call the authentication callback twice to check that it reports online once."""
            self.assertEqual(delete_tokens, {})
            assert not migration_only
            callback = cast(Callable[[], None], args[-1])
            observed_status_counts.append(len(status_calls))
            callback()
            callback()

        rng = mock.Mock()
        rng.normalvariate.return_value = Delay.RELAY_CLIENT_MAX_RANDOM_DELAY.value + 100
        with mock.patch('src.backend.relay.process_client.requests.session', return_value=self.session), \
             mock.patch('src.backend.relay.process_client.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_client.send_contact_request') as send_request, \
             mock.patch('src.backend.relay.process_client.load_url_token_public_key', return_value=public_key), \
             mock.patch('src.backend.relay.process_client.update_url_token', return_value=(token, public_key)) as update, \
             mock.patch('src.backend.relay.process_client.show_contact_status', side_effect=show_status), \
             mock.patch('src.backend.relay.process_client.load_message_batch', side_effect=load_batch) as load, \
             mock.patch('src.backend.relay.process_client.process_group_member_requests') as groups, \
             mock.patch('src.backend.relay.process_client.random.SystemRandom', return_value=rng), \
             mock.patch('src.backend.relay.process_client.time.sleep') as sleep:
            process_client(self.queues,
                           self.gateway,
                           self.profile,
                           self.contact,
                           mock.sentinel.private_key,
                           IntPortNumberTor(19050),
                           mock.sentinel.buffer_key,
                           BoolUnitTesting(True),
                           True,
                           False,
                           mock.sentinel.group_queue,
                           self.profile,
                           'user name',
                           'p@ss')

        proxy = 'socks5h://user%20name:p%40ss@127.0.0.1:19050'
        self.assertEqual(self.session.proxies, {'http': proxy, 'https': proxy})
        log.assert_called_once_with(self.queues, f'Connecting to {self.contact.short_address}...')
        send_request.assert_called_once_with(self.session, self.profile, self.contact, self.queues)
        update.assert_called_once_with(self.queues,
                                       mock.sentinel.private_key,
                                       public_key,
                                       None,
                                       None,
                                       self.contact,
                                       self.profile)

        self.assertEqual(observed_status_counts, [0])
        self.assertEqual(status_calls, [True])
        load.assert_called_once()
        self.assertEqual(load.call_args.args[4], token)
        self.assertIs(load.call_args.args[5], mock.sentinel.buffer_key)
        self.assertEqual(load.call_args.args[6:9], (self.profile, True, False))
        groups.assert_called_once_with(self.queues,
                                       self.session,
                                       self.contact,
                                       token,
                                       mock.sentinel.group_queue,
                                       self.profile)

        rng.normalvariate.assert_called_once()
        self.assertEqual(sleep.call_args_list[-1], mock.call(Delay.RELAY_CLIENT_MAX_RANDOM_DELAY.value))

    def test_retries_every_unauthenticated_path_and_keeps_authenticated_soft_error_online(self) -> None:
        """Remain offline through failed handshakes and retain online state after authenticated failure."""
        token       = StrURLToken('token')
        public_key  = mock.sentinel.public_key
        public_keys = iter((None, public_key, public_key, public_key, public_key, public_key))
        updates     = iter(((None, public_key),
                            (token, public_key),
                            (token, public_key),
                            (token, public_key),
                            (token, public_key)))
        batch_actions = iter(('silent', 'fail-before', 'fail-after', 'success'))
        statuses: list[bool] = []
        pending_tokens: list[dict[str, bytes]] = []

        def show_status(_contact, online, delay, _is_online, _queues, _profile):
            """Record retry transitions while advancing the poll delay."""
            statuses.append(bool(online))
            return BoolIsOnline(online), FloatCheckDelay(float(delay) + 1)

        def load_batch(*args          : object,
                       migration_only : bool,
                       delete_tokens  : dict[str, bytes],
                       ) -> None:
            """Drive silent, pre-authentication, post-authentication, and successful responses."""
            assert not migration_only
            pending_tokens.append(delete_tokens)
            if len(pending_tokens) == 1:
                self.assertEqual(delete_tokens, {})
                delete_tokens['message'] = b'acknowledgement'
            else:
                self.assertIs(delete_tokens, pending_tokens[0])
                self.assertEqual(delete_tokens, {'message': b'acknowledgement'})

            action   = next(batch_actions)
            callback = cast(Callable[[], None], args[-1])
            if action == 'fail-before':
                raise SoftError('before')
            if action in ('fail-after', 'success'):
                callback()
            if action == 'fail-after':
                raise SoftError('after')

        rng = mock.Mock()
        rng.normalvariate.return_value = -100
        with mock.patch('src.backend.relay.process_client.requests.session', return_value=self.session), \
             mock.patch('src.backend.relay.process_client.secrets.token_urlsafe', side_effect=('generated-user', 'generated-pass')), \
             mock.patch('src.backend.relay.process_client.queue_relay_gui_log'), \
             mock.patch('src.backend.relay.process_client.send_contact_request') as send_request, \
             mock.patch('src.backend.relay.process_client.load_url_token_public_key', side_effect=lambda *_: next(public_keys)), \
             mock.patch('src.backend.relay.process_client.update_url_token', side_effect=lambda *_: next(updates)), \
             mock.patch('src.backend.relay.process_client.show_contact_status', side_effect=show_status), \
             mock.patch('src.backend.relay.process_client.load_message_batch', side_effect=load_batch), \
             mock.patch('src.backend.relay.process_client.process_group_member_requests'), \
             mock.patch('src.backend.relay.process_client.random.SystemRandom', return_value=rng), \
             mock.patch('src.backend.relay.process_client.time.sleep', side_effect=[EOFError] + [None] * 20) as sleep:
            process_client(self.queues,
                           self.gateway,
                           None,
                           self.contact,
                           mock.sentinel.private_key,
                           IntPortNumberTor(9050),
                           mock.sentinel.buffer_key,
                           BoolUnitTesting(True),
                           local_profile_id=self.profile)

        self.assertEqual(self.session.proxies,
                         {'http':  'socks5h://generated-user:generated-pass@127.0.0.1:9050',
                          'https': 'socks5h://generated-user:generated-pass@127.0.0.1:9050'})
        send_request.assert_not_called()
        self.assertEqual(len(pending_tokens), 4)
        self.assertEqual(statuses, [False, False, False, False, True, True])
        self.assertEqual(sleep.call_args_list[-1], mock.call(0))

    def test_non_unit_client_starts_next_polling_cycle(self) -> None:
        """Continue after a successful production iteration instead of returning."""
        self.session.proxies = {}

        def authenticate(*args          : object,
                         migration_only : bool,
                         delete_tokens  : dict[str, bytes],
                         ) -> None:
            """Mark the simulated response as authenticated."""
            self.assertEqual(delete_tokens, {})
            assert not migration_only
            cast(Callable[[], None], args[-1])()

        with mock.patch('src.backend.relay.process_client.requests.session',      return_value=self.session), \
             mock.patch('src.backend.relay.process_client.secrets.token_urlsafe', side_effect=('user', 'pass')), \
             mock.patch('src.backend.relay.process_client.queue_relay_gui_log'), \
             mock.patch('src.backend.relay.process_client.load_url_token_public_key', return_value=mock.sentinel.public_key), \
             mock.patch('src.backend.relay.process_client.update_url_token',         return_value=(StrURLToken('token'), mock.sentinel.public_key)), \
             mock.patch('src.backend.relay.process_client.show_contact_status',      return_value=(BoolIsOnline(True), FloatCheckDelay(1))), \
             mock.patch('src.backend.relay.process_client.load_message_batch',       side_effect=authenticate), \
             mock.patch('src.backend.relay.process_client.process_group_member_requests'), \
             mock.patch('src.backend.relay.process_client.random.SystemRandom') as random_type, \
             mock.patch('src.backend.relay.process_client.time.sleep',
                        side_effect=(None, None, RuntimeError('stop'))):
            random_type.return_value.normalvariate.return_value = 0
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_client(self.queues,
                               self.gateway,
                               None,
                               self.contact,
                               mock.sentinel.private_key,
                               IntPortNumberTor(9050),
                               mock.sentinel.buffer_key,
                               local_profile_id=self.profile)


class TestFailGroupMemberRequests(unittest.TestCase):
    """Test completion notifications for refreshes that cannot reach the contact."""

    def test_absent_queue_does_not_emit_completion(self) -> None:
        """Leave GUI refresh state untouched when the client has no request queue."""
        with mock.patch('src.backend.relay.process_client.queue_relay_gui_group_refresh_event') as notify:
            fail_group_member_requests(mock.sentinel.queues,
                                       nick_to_contact_pub_key('Alice'),
                                       None,
                                       nick_to_profile_pub_key('Work'))
        notify.assert_not_called()

    def test_completes_all_pending_refreshes_for_the_contact_and_profile(self) -> None:
        """Drain queued identifiers in order and scope each completion to its owner."""
        requests: queue.Queue[object] = queue.Queue()
        requests.put('group-a')
        requests.put(42)

        contact = nick_to_contact_pub_key('Alice')
        profile = nick_to_profile_pub_key('Work')

        request_queue = cast('ProcessQueue[str]', cast(object, requests))
        with mock.patch('src.backend.relay.process_client.queue_relay_gui_group_refresh_event') as notify:
            fail_group_member_requests(mock.sentinel.queues, contact, request_queue, profile)
            self.assertTrue(requests.empty())
            fail_group_member_requests(mock.sentinel.queues, contact, request_queue, profile)

        self.assertEqual(notify.call_args_list,
                         [mock.call(mock.sentinel.queues, profile.onion_address, 'group-a', contact.onion_address),
                          mock.call(mock.sentinel.queues, profile.onion_address, '42', contact.onion_address)])


class TestProcessGroupMemberRequests(unittest.TestCase):
    """Test bounded draining of one contact client's refresh queue."""

    def test_absent_queue_returns_without_fetching(self) -> None:
        """Treat group refresh support as optional for clients without the queue."""
        with mock.patch('src.backend.relay.process_client.fetch_group_member_list') as fetch:
            process_group_member_requests(mock.sentinel.queues,
                                          mock.sentinel.session,
                                          mock.sentinel.contact,
                                          StrURLToken('token'),
                                          None)
        fetch.assert_not_called()

    def test_present_queue_requires_profile_identity(self) -> None:
        """Reject refresh routing that cannot identify its local profile."""
        with self.assertRaisesRegex(ValidationError, 'requires a local profile identity'):
            process_group_member_requests(mock.sentinel.queues,
                                          mock.sentinel.session,
                                          mock.sentinel.contact,
                                          StrURLToken('token'),
                                          cast('ProcessQueue[str]', cast(object, queue.Queue())))

    def test_drains_every_group_id_in_order_and_preserves_profile_scope(self) -> None:
        """Convert queued identifiers to text and stop cleanly when empty."""
        requests: queue.Queue[object] = queue.Queue()
        requests.put('group-a')
        requests.put(42)

        with mock.patch('src.backend.relay.process_client.fetch_group_member_list') as fetch:
            process_group_member_requests(mock.sentinel.queues,
                                          mock.sentinel.session,
                                          mock.sentinel.contact,
                                          StrURLToken('token'),
                                          cast('ProcessQueue[str]', cast(object, requests)),
                                          mock.sentinel.profile)

        self.assertEqual(fetch.call_args_list,
                         [mock.call(mock.sentinel.queues, mock.sentinel.session, mock.sentinel.contact, StrURLToken('token'), 'group-a', mock.sentinel.profile),
                          mock.call(mock.sentinel.queues, mock.sentinel.session, mock.sentinel.contact, StrURLToken('token'), '42',      mock.sentinel.profile)])


if __name__ == '__main__':
    unittest.main()
