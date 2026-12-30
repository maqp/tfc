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

import queue
import signal
import unittest

from datetime import datetime
from typing import Callable, cast, Optional as O
from unittest import mock

from src.backend.relay.process_client_scheduler import (
    add_new_client_process,
    ClientRoute,
    ProcDict,
    process_client_scheduler,
    process_group_member_refresh_requests,
    remove_client_process,
    set_contact_blocked,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.queues import RelayQueue
from src.common.statics import QueueSignal
from src.common.types_compound import ClientMgmtCommandTuple
from src.common.types_custom import BoolContactIsBlocked, BoolIsPending, BoolUnitTesting, IntPortNumberTor
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


def scheduler_queues() -> RelayQueue:
    """Return scheduler queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        queues = RelayQueue()
    queues.from_rec_to_sch_client_contact_mgmt_commands.put(
        {nick_to_profile_pub_key('Work'): mock.sentinel.private_key,
         nick_to_profile_pub_key('Family'): mock.sentinel.private_key})
    return queues


class FakeProcess:
    """Record worker creation, start, and termination in memory."""

    instances: list['FakeProcess'] = []

    def __init__(self, *, target: O[Callable[..., object]], args: tuple[object, ...]) -> None:
        self.target     = target
        self.args       = args
        self.started    = False
        self.terminated = False
        self.joined = False
        self.join_timeout: O[float] = None
        self.alive      = True
        self.instances.append(self)

    def start(self) -> None:
        """Record process start."""
        self.started = True

    def terminate(self) -> None:
        """Record process termination."""
        self.terminated = True
        self.alive = False

    def is_alive(self) -> bool:
        """Return the configured liveness state."""
        return self.alive

    def join(self, timeout: float) -> None:
        """Record that the retired client was reaped and the requested timeout."""
        self.joined = True
        self.join_timeout = timeout


class TestProcessClientScheduler(unittest.TestCase):
    """Test scheduler startup and contact client commands."""

    def setUp(self) -> None:
        """Create typed routing identities."""
        self.profile = nick_to_profile_pub_key('Work')
        self.contact = nick_to_contact_pub_key('Alice')

    def test_dispatches_seven_field_commands(self) -> None:
        """Select per-profile keys and preserve the fixed command fields."""
        cases = (
            ((QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], BoolIsPending(True), True,
              self.profile, mock.sentinel.profile_key, False), 'add'),
            ((QueueSignal.RP_REMOVE_CONTACT_HEADER, [self.contact], BoolIsPending(False), None, self.profile, None, False), 'remove'),
            ((QueueSignal.RP_MIGRATE_CONTACT_HEADER, [self.contact], BoolIsPending(False), None, self.profile, None, False), 'migrate'),
            ((cast(QueueSignal, cast(object, b'unknown')), [self.contact], BoolIsPending(False), None, self.profile, None, False), 'unknown'),
        )
        for command, expected in cases:
            with self.subTest(expected=expected):
                queues = scheduler_queues()
                queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(19050), self.profile))
                queues.from_txp_to_cli_buffer_key.put(mock.sentinel.default_key)
                queues.from_rec_to_sch_client_contact_mgmt_commands.put(command)
                queues.unit_test.put(BoolUnitTesting(True))

                with mock.patch('src.backend.relay.process_client_scheduler.process_group_member_refresh_requests'), \
                     mock.patch('src.backend.relay.process_client_scheduler.add_new_client_process') as add, \
                     mock.patch('src.backend.relay.process_client_scheduler.remove_client_process') as remove:
                    process_client_scheduler(queues,
                                             mock.sentinel.gateway,
                                             BoolUnitTesting(True))

                if expected == 'add':
                    add.assert_called_once_with(queues,
                                                mock.sentinel.gateway,
                                                IntPortNumberTor(19050),
                                                {},
                                                self.profile,
                                                [self.contact],
                                                True,
                                                mock.sentinel.private_key,
                                                mock.sentinel.default_key,
                                                True,
                                                command_buffer_key=mock.sentinel.profile_key)
                    remove.assert_not_called()
                elif expected == 'remove':
                    remove.assert_called_once_with({}, [self.contact], self.profile, queues)
                    add.assert_not_called()
                elif expected == 'migrate':
                    remove.assert_called_once_with({}, [self.contact], self.profile, queues, migrated=True)
                    add.assert_not_called()
                    self.assertEqual(queues.from_cli_to_onion_url_tokens.get_nowait(), (self.profile, self.contact, None))
                else:
                    add.assert_not_called()
                    remove.assert_not_called()

    def test_waits_for_startup_data_then_handles_group_only_wakeup(self) -> None:
        """Poll empty startup queues and allow a GUI refresh to wake the scheduler."""
        queues = scheduler_queues()
        sleep_count = 0

        def release_next_input(_delay: float) -> None:
            """Release each startup or runtime input after one polling cycle."""
            nonlocal sleep_count
            sleep_count += 1
            if sleep_count == 1:
                queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
            elif sleep_count == 2:
                queues.from_txp_to_cli_buffer_key.put(mock.sentinel.buffer_key)
            elif sleep_count == 3:
                queues.from_gui_to_sch_group_member_refresh.put(('invalid', 'group', self.profile.onion_address))
            elif sleep_count == 4:
                queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                    cast(ClientMgmtCommandTuple, cast(object, (b'unknown', [], False, None, self.profile, None, False))))
            elif sleep_count == 5:
                queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                    cast(ClientMgmtCommandTuple, cast(object, (b'unknown', [], False, None, self.profile, None, False))))
                queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_client_scheduler.time.sleep', side_effect=release_next_input), \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_group_refresh_event') as event:
            process_client_scheduler(queues,
                                     mock.sentinel.gateway,
                                     BoolUnitTesting(True))

        self.assertEqual(sleep_count, 5)
        log.assert_called_once()
        event.assert_called_once_with(queues, self.profile.onion_address, 'group', 'invalid')

    def test_group_only_wakeup_after_key_snapshot_honors_stop_signal(self) -> None:
        """Drain a GUI refresh after loading profile keys and exit without a contact command."""
        queues = scheduler_queues()
        queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
        queues.from_txp_to_cli_buffer_key.put(mock.sentinel.buffer_key)

        def release_refresh(_delay: float) -> None:
            """Wake the idle scheduler only after it has consumed the profile key snapshot."""
            self.assertTrue(queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
            queues.from_gui_to_sch_group_member_refresh.put(('invalid', 'group', self.profile.onion_address))
            queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_client_scheduler.time.sleep', side_effect=release_refresh) as sleep, \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log'), \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_group_refresh_event') as event, \
             mock.patch('src.backend.relay.process_client_scheduler.add_new_client_process') as add:
            process_client_scheduler(queues, mock.sentinel.gateway, BoolUnitTesting(True))

        sleep.assert_called_once_with(0.1)
        add.assert_not_called()
        event.assert_called_once_with(queues, self.profile.onion_address, 'group', 'invalid')
        self.assertTrue(queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
        self.assertTrue(queues.from_gui_to_sch_group_member_refresh.empty())

    def test_role_changes_replace_clients_and_only_migration_removal_revokes_token(self) -> None:
        """Restart changed roles, reuse repeated roles, and revoke confirmation tokens on removal."""
        FakeProcess.instances.clear()
        queues = scheduler_queues()
        queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
        queues.from_txp_to_cli_buffer_key.put(mock.sentinel.default_key)
        for header, migration_only in ((QueueSignal.RP_ADD_CONTACT_HEADER, False),
                                       (QueueSignal.RP_ADD_CONTACT_HEADER, True),
                                       (QueueSignal.RP_ADD_CONTACT_HEADER, True),
                                       (QueueSignal.RP_ADD_CONTACT_HEADER, False),
                                       (QueueSignal.RP_REMOVE_CONTACT_HEADER, False),
                                       (QueueSignal.RP_ADD_CONTACT_HEADER, True),
                                       (QueueSignal.RP_REMOVE_CONTACT_HEADER, True)):
            queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                (header, [self.contact], BoolIsPending(False), None,
                 self.profile, mock.sentinel.profile_key, migration_only))

        def stop_after_last_command(_queues: RelayQueue, clients: ProcDict) -> None:
            """Request test shutdown just before the final migration-client removal."""
            self.assertTrue(queues.from_cli_to_onion_url_tokens.empty())
            if queues.from_rec_to_sch_client_contact_mgmt_commands.qsize() == 1:
                self.assertEqual(set(clients), {(self.profile, self.contact)})
                queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_client_scheduler.Process', FakeProcess), \
             mock.patch('src.backend.relay.process_client_scheduler.Queue', side_effect=queue.Queue), \
             mock.patch('src.backend.relay.process_client_scheduler.process_group_member_refresh_requests',
                        side_effect=stop_after_last_command) as refresh:
            process_client_scheduler(queues, mock.sentinel.gateway, BoolUnitTesting(True), e2e_test_port_number=19051)

        self.assertEqual(len(FakeProcess.instances), 4)
        for process, migration_only in zip(FakeProcess.instances, (False, True, False, True), strict=True):
            self.assertTrue(process.started)
            self.assertTrue(process.terminated)
            self.assertTrue(process.joined)
            self.assertEqual(process.join_timeout, 10)
            self.assertIs(process.args[6], mock.sentinel.profile_key)
            self.assertIs(process.args[11], self.profile)
            self.assertEqual(process.args[14], 19051)
            self.assertEqual(process.args[15:], (True,) if migration_only else ())

        self.assertEqual(refresh.call_args.args[1], {})
        self.assertEqual(queues.from_cli_to_onion_url_tokens.get_nowait(), (self.profile, self.contact, None))
        self.assertTrue(queues.from_cli_to_onion_url_tokens.empty())
        for _ in range(2):
            self.assertEqual(queues.relay_gui_log_messages.get_nowait()[1], f'Removed {self.contact.short_address}')
        self.assertTrue(queues.relay_gui_log_messages.empty())

    def test_group_only_wakeup_honors_unit_test_stop_signal(self) -> None:
        """Exit after draining GUI refresh work when no contact command follows."""
        queues = scheduler_queues()
        queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
        queues.from_txp_to_cli_buffer_key.put(mock.sentinel.buffer_key)
        queues.from_gui_to_sch_group_member_refresh.put(('invalid', 'group', self.profile.onion_address))
        queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log'), \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_group_refresh_event'):
            process_client_scheduler(queues,
                                     mock.sentinel.gateway,
                                     BoolUnitTesting(True))

        self.assertTrue(queues.from_gui_to_sch_group_member_refresh.empty())

    def test_promotion_restarts_client_without_contact_removal_log(self) -> None:
        """Switch the pending client to normal mode with truthful Relay feedback."""
        queues = scheduler_queues()
        queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
        queues.from_txp_to_cli_buffer_key.put(mock.sentinel.buffer_key)
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_PROMOTE_CONTACT_HEADER, [self.contact], BoolIsPending(False), None, self.profile, None, False))
        queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_client_scheduler.remove_client_process') as remove, \
             mock.patch('src.backend.relay.process_client_scheduler.add_new_client_process') as add, \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log') as log:
            process_client_scheduler(queues, mock.sentinel.gateway,
                                     BoolUnitTesting(True),
                                     e2e_test_port_number=19051)

        remove.assert_called_once_with({}, [self.contact], profile_pub_key=self.profile)
        add.assert_called_once_with(queues, mock.sentinel.gateway, IntPortNumberTor(9050),
                                    {}, self.profile, [self.contact], False,
                                    mock.sentinel.private_key, mock.sentinel.buffer_key,
                                    command_buffer_key=None,
                                    e2e_test_port_number=19051)
        log.assert_called_once_with(queues,
                                    f'Restarting connection to {self.contact.short_address} after key exchange')

    def test_migration_retires_only_the_old_profile_route_with_migration_feedback(self) -> None:
        """Reap the migrated client while retaining another profile's contact connection."""
        queues = scheduler_queues()
        queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
        queues.from_txp_to_cli_buffer_key.put(mock.sentinel.buffer_key)
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_MIGRATE_CONTACT_HEADER, [self.contact], BoolIsPending(False), None, self.profile, None, False))
        queues.unit_test.put(BoolUnitTesting(True))

        process       = mock.Mock()
        other_process = mock.Mock()
        other_profile = nick_to_profile_pub_key('Home')
        process.is_alive.return_value = False
        clients = cast(ProcDict, cast(object, {(self.profile, self.contact): (process, queue.Queue()),
                                              (other_profile, self.contact): (other_process, queue.Queue())}))

        def install_clients(_queues: RelayQueue, proc_dict: ProcDict) -> None:
            """Install two existing routes before the scheduler consumes migration."""
            proc_dict.update(clients)

        with mock.patch('src.backend.relay.process_client_scheduler.process_group_member_refresh_requests',
                        side_effect=install_clients) as refresh, \
             mock.patch('src.backend.relay.process_client_scheduler.add_new_client_process') as add:
            process_client_scheduler(queues, mock.sentinel.gateway, BoolUnitTesting(True))

        process.terminate.assert_called_once_with()
        process.join.assert_called_once_with(timeout=10)
        process.kill.assert_not_called()
        other_process.terminate.assert_not_called()
        other_process.join.assert_not_called()
        add.assert_not_called()
        self.assertEqual(refresh.call_args.args[1],
                         {(other_profile, self.contact): clients[(other_profile, self.contact)]})
        timestamp, message = queues.relay_gui_log_messages.get_nowait()
        self.assertIsInstance(timestamp, datetime)
        self.assertEqual(message, f'Migrated {self.contact.short_address}')
        self.assertTrue(queues.relay_gui_log_messages.empty())

    def test_block_commands_filter_resume_and_promotion_until_unblocked(self) -> None:
        """Prevent restarts of one blocked route while preserving other contacts and profiles."""
        queues = scheduler_queues()
        other_profile = nick_to_profile_pub_key('Family')
        other_contact = nick_to_contact_pub_key('Bob')
        queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
        queues.from_txp_to_cli_buffer_key.put(mock.sentinel.buffer_key)
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(True)))
        for header, contacts, profile in (
                (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact, other_contact], self.profile),
                (QueueSignal.RP_PROMOTE_CONTACT_HEADER, [self.contact], self.profile),
                (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], other_profile)):
            queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                (header, contacts, BoolIsPending(False), None, profile, None, False))
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(False)))
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], BoolIsPending(False), None, self.profile, None, False))

        def stop_after_last_command(*_args: object, **_kwargs: object) -> None:
            """End the deterministic scheduler run after it consumes the final resume."""
            if queues.from_rec_to_sch_client_contact_mgmt_commands.empty():
                queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch('src.backend.relay.process_client_scheduler.add_new_client_process',
                        side_effect=stop_after_last_command) as add, \
             mock.patch('src.backend.relay.process_client_scheduler.remove_client_process') as remove, \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log') as log:
            process_client_scheduler(queues, mock.sentinel.gateway, BoolUnitTesting(True))

        expected_routes: tuple[tuple[list[OnionPublicKeyContact], OnionPublicKeyProfile], ...] = (
            ([other_contact], self.profile), ([], self.profile),
            ([self.contact], other_profile), ([self.contact], self.profile))
        self.assertEqual(add.call_count, len(expected_routes))
        for invocation, (contacts, profile) in zip(add.call_args_list, expected_routes, strict=True):
            self.assertEqual(invocation.args[5], contacts)
            actual_profile = invocation.args[4]
            self.assertEqual(actual_profile, profile)
        remove.assert_called_once_with({}, [self.contact], profile_pub_key=self.profile)
        self.assertEqual(log.call_args_list,
                         [mock.call(queues, f'Blocked {self.contact.short_address}'),
                          mock.call(queues, f'Unblocked {self.contact.short_address}')])
        self.assertEqual(queues.from_cli_to_onion_url_tokens.get_nowait(), (self.profile, self.contact, None))
        self.assertTrue(queues.from_cli_to_onion_url_tokens.empty())

    def test_block_command_honors_unit_test_stop_signal(self) -> None:
        """Process a final block command without waiting for another queue entry."""
        queues = scheduler_queues()
        queues.from_tor_to_sch_client_tor_data.put((IntPortNumberTor(9050), self.profile))
        queues.from_txp_to_cli_buffer_key.put(mock.sentinel.buffer_key)
        queues.from_rec_to_sch_client_contact_mgmt_commands.put(
            DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(True)))
        queues.unit_test.put(BoolUnitTesting(True))
        with mock.patch('src.backend.relay.process_client_scheduler.add_new_client_process') as add:
            process_client_scheduler(queues, mock.sentinel.gateway, BoolUnitTesting(True))
        add.assert_not_called()
        self.assertTrue(queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
        self.assertEqual(queues.from_cli_to_onion_url_tokens.get_nowait(), (self.profile, self.contact, None))

    def test_sigterm_terminates_all_children_and_reaps_stubborn_clients_before_exit(self) -> None:
        """Bound shutdown waits and include children outside the registered route map."""
        cooperative = mock.Mock()
        stubborn    = mock.Mock()
        cooperative.is_alive.return_value = False
        stubborn.is_alive.return_value    = True
        shutdown_calls = mock.Mock()
        shutdown_calls.attach_mock(cooperative, 'cooperative')
        shutdown_calls.attach_mock(stubborn, 'stubborn')

        def deliver_sigterm(signum: int, handler: int | Callable[[int, object], None]) -> None:
            """Invoke the scheduler's registered signal callback without changing OS handlers."""
            if callable(handler):
                handler(signum, None)

        with mock.patch('src.backend.relay.process_client_scheduler.signal.signal', side_effect=deliver_sigterm) as register, \
             mock.patch('src.backend.relay.process_client_scheduler.active_children', return_value=[cooperative, stubborn]) as children, \
             mock.patch('src.backend.relay.process_client_scheduler.time.monotonic', side_effect=[10.0, 10.25, 12.0]), \
             mock.patch('src.backend.relay.process_client_scheduler.os._exit', side_effect=SystemExit(0)) as exit_process:
            with self.assertRaises(SystemExit) as raised:
                process_client_scheduler(scheduler_queues(), mock.sentinel.gateway)

        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(register.call_args_list[0].args[0], signal.SIGTERM)
        self.assertTrue(callable(register.call_args_list[0].args[1]))
        self.assertEqual(register.call_args_list[1], mock.call(signal.SIGTERM, signal.SIG_IGN))
        self.assertEqual(register.call_count, 2)
        children.assert_called_once_with()
        self.assertEqual(shutdown_calls.mock_calls,
                         [mock.call.cooperative.terminate(), mock.call.stubborn.terminate(),
                          mock.call.cooperative.join(timeout=0.75), mock.call.stubborn.join(timeout=0.0),
                          mock.call.cooperative.is_alive(), mock.call.stubborn.is_alive(), mock.call.stubborn.kill(),
                          mock.call.cooperative.join(timeout=1.0), mock.call.stubborn.join(timeout=1.0)])
        exit_process.assert_called_once_with(0)

    def test_sigterm_exits_even_when_child_cleanup_raises(self) -> None:
        """Keep a failed cleanup from entering multiprocessing's unbounded exit joins."""
        process = mock.Mock()
        process.terminate.side_effect = OSError('child cleanup failed')

        def deliver_sigterm(signum: int, handler: int | Callable[[int, object], None]) -> None:
            """Invoke the installed shutdown callback with all OS side effects isolated."""
            if callable(handler):
                handler(signum, None)

        with mock.patch('src.backend.relay.process_client_scheduler.signal.signal', side_effect=deliver_sigterm), \
             mock.patch('src.backend.relay.process_client_scheduler.active_children', return_value=[process]), \
             mock.patch('src.backend.relay.process_client_scheduler.os._exit', side_effect=SystemExit(0)) as exit_process:
            with self.assertRaises(SystemExit) as raised:
                process_client_scheduler(scheduler_queues(), mock.sentinel.gateway)

        self.assertEqual(raised.exception.code, 0)
        process.terminate.assert_called_once_with()
        process.join.assert_not_called()
        exit_process.assert_called_once_with(0)


class TestClientProcessChanges(unittest.TestCase):
    """Test profile-scoped process creation, replacement, and removal."""

    def setUp(self) -> None:
        """Create routes and reset fake-process state."""
        FakeProcess.instances.clear()
        self.queues   = scheduler_queues()
        self.profile  = nick_to_profile_pub_key('Work')
        self.profile2 = nick_to_profile_pub_key('Personal')
        self.contact  = nick_to_contact_pub_key('Alice')

    def test_blocking_reaps_only_its_profile_route_and_skips_repeated_updates(self) -> None:
        """Revoke tokens after reaping and leave another profile's same contact running."""
        process       = mock.Mock()
        other_process = mock.Mock()
        process.is_alive.return_value = False
        route       = (self.profile, self.contact)
        other_route = (self.profile2, self.contact)
        clients = cast(ProcDict, cast(object, {route: (process, queue.Queue()), other_route: (other_process, queue.Queue())}))
        blocked_routes: set[ClientRoute] = set()

        def observe_reaping(*, timeout: float) -> None:
            """Ensure the retiring client cannot publish after token revocation."""
            self.assertEqual(timeout, 10)
            self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())
            self.assertTrue(self.queues.relay_gui_log_messages.empty())

        process.join.side_effect = observe_reaping
        block = DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(True))
        set_contact_blocked(self.queues, clients, blocked_routes, block)
        process.terminate.assert_called_once_with()
        process.join.assert_called_once_with(timeout=10)
        process.kill.assert_not_called()
        other_process.terminate.assert_not_called()
        self.assertEqual(set(clients), {other_route})
        self.assertEqual(blocked_routes, {route})
        self.assertEqual(self.queues.from_cli_to_onion_url_tokens.get_nowait(), (*route, None))
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1], f'Blocked {self.contact.short_address}')

        set_contact_blocked(self.queues, clients, blocked_routes, block)
        self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        unblock = DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(False))
        set_contact_blocked(self.queues, clients, blocked_routes, unblock)
        self.assertEqual(blocked_routes, set())
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1], f'Unblocked {self.contact.short_address}')
        set_contact_blocked(self.queues, clients, blocked_routes, unblock)
        self.assertTrue(self.queues.relay_gui_log_messages.empty())
        self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())
        self.assertEqual(process.terminate.call_count, 1)
        self.assertEqual(process.join.call_count, 1)
        self.assertEqual(set(clients), {other_route})
        other_process.join.assert_not_called()

    def test_adds_isolated_clients_with_exact_keys_credentials_and_roles(self) -> None:
        """Create distinct profile routes and pass every client dependency in order."""
        clients: ProcDict = {}
        with mock.patch('src.backend.relay.process_client_scheduler.Process', FakeProcess), \
             mock.patch('src.backend.relay.process_client_scheduler.Queue', side_effect=queue.Queue), \
             mock.patch('src.backend.relay.process_client_scheduler.secrets.token_urlsafe',
                        side_effect=('user-a', 'pass-a', 'user-b', 'pass-b')):

            add_new_client_process(self.queues,
                                   mock.sentinel.gateway,
                                   IntPortNumberTor(19050),
                                   clients,
                                   self.profile,
                                   [self.contact],
                                   BoolIsPending(True),
                                   mock.sentinel.private_key,
                                   mock.sentinel.default_key,
                                   True,
                                   mock.sentinel.profile_key)

            add_new_client_process(self.queues,
                                   mock.sentinel.gateway,
                                   IntPortNumberTor(19050),
                                   clients,
                                   self.profile2,
                                   [self.contact],
                                   BoolIsPending(False),
                                   mock.sentinel.private_key,
                                   mock.sentinel.default_key)

        self.assertEqual(set(clients), {(self.profile, self.contact), (self.profile2, self.contact)})
        self.assertTrue(all(process.started for process in FakeProcess.instances))

        pending_args  = FakeProcess.instances[0].args
        existing_args = FakeProcess.instances[1].args
        self.assertIs(pending_args[2], self.profile)
        self.assertIs(pending_args[6], mock.sentinel.profile_key)
        self.assertEqual(pending_args[8:10], (True, True))
        self.assertIs(pending_args[11], self.profile)
        self.assertIs(existing_args[2], None)
        self.assertIs(existing_args[6], mock.sentinel.default_key)
        self.assertEqual(existing_args[8:10], (None, False))
        self.assertEqual([self.queues.from_sch_to_onion_socks_auth.get_nowait() for _ in range(2)],
                         [('user-a', self.profile.onion_address,  self.contact.onion_address),
                          ('user-b', self.profile2.onion_address, self.contact.onion_address)])

    def test_route_is_reused_until_it_switches_to_pending(self) -> None:
        """Keep established clients and restart a route that changes into pending mode."""
        old_process = FakeProcess(target=None, args=())
        clients = cast(ProcDict, cast(object, {(self.profile, self.contact): (old_process, queue.Queue())}))

        with mock.patch('src.backend.relay.process_client_scheduler.Process', FakeProcess), \
             mock.patch('src.backend.relay.process_client_scheduler.Queue', side_effect=queue.Queue), \
             mock.patch('src.backend.relay.process_client_scheduler.secrets.token_urlsafe', side_effect=('replacement-user', 'replacement-pass')), \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log'):

            add_new_client_process(self.queues,
                                   mock.sentinel.gateway,
                                   IntPortNumberTor(19050),
                                   clients,
                                   self.profile,
                                   [self.contact],
                                   BoolIsPending(False),
                                   mock.sentinel.private_key,
                                   mock.sentinel.buffer_key)

            self.assertEqual(len(FakeProcess.instances), 1)

            add_new_client_process(self.queues,
                                   mock.sentinel.gateway,
                                   IntPortNumberTor(19050),
                                   clients,
                                   self.profile,
                                   [self.contact],
                                   BoolIsPending(True),
                                   mock.sentinel.private_key,
                                   mock.sentinel.buffer_key)

        self.assertTrue(old_process.terminated)
        self.assertTrue(old_process.joined)
        self.assertEqual(len(FakeProcess.instances), 2)
        self.assertIsNot(clients[(self.profile, self.contact)][0], old_process)

    def test_removal_selects_only_the_requested_profile_route(self) -> None:
        """Keep the same contact's other profile running until explicitly removed."""
        profiled_a = FakeProcess(target=None, args=())
        profiled_b = FakeProcess(target=None, args=())
        clients = cast(ProcDict, cast(object, {
            (self.profile, self.contact): (profiled_a, queue.Queue()),
            (self.profile2, self.contact): (profiled_b, queue.Queue())}))

        with mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log') as log:
            remove_client_process(clients, [self.contact], self.profile, self.queues)
            self.assertTrue(profiled_a.terminated)
            self.assertFalse(profiled_b.terminated)
            self.assertEqual(set(clients), {(self.profile2, self.contact)})
            remove_client_process(clients, [self.contact], self.profile)
            remove_client_process(clients, [nick_to_contact_pub_key('Missing')], self.profile, self.queues)
            remove_client_process(clients, [self.contact], self.profile2, self.queues)

        self.assertTrue(profiled_a.joined)
        self.assertTrue(profiled_b.terminated)
        self.assertTrue(profiled_b.joined)
        self.assertEqual(clients, {})
        self.assertEqual(log.call_count, 2)

    def test_removal_kills_and_joins_a_client_that_does_not_finish(self) -> None:
        """Keep replacement bounded when a client is stuck in its transport."""
        process = mock.Mock()
        process.is_alive.return_value = True
        clients = cast(ProcDict, cast(object, {(self.profile, self.contact): (process, queue.Queue())}))
        remove_client_process(clients, [self.contact], profile_pub_key=self.profile)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()
        self.assertEqual(process.join.call_args_list,
                         [mock.call(timeout=10), mock.call(timeout=10)])
        self.assertEqual(clients, {})


class TestGroupMemberRefreshRouting(unittest.TestCase):
    """Test GUI refresh routing across profile-scoped client processes."""

    def test_rejects_invalid_missing_and_dead_routes_but_queues_live_profile_routes(self) -> None:
        """Emit completion for every failure and route only to the requested live profile client."""
        queues         = scheduler_queues()
        profile1       = nick_to_profile_pub_key('Work')
        profile2       = nick_to_profile_pub_key('Personal')
        contact        = nick_to_contact_pub_key('Alice')
        other_contact = nick_to_contact_pub_key('Unscoped')

        live1 = mock.Mock(is_alive=mock.Mock(return_value=True))
        live2 = mock.Mock(is_alive=mock.Mock(return_value=True))
        dead  = mock.Mock(is_alive=mock.Mock(return_value=False))
        request1: queue.Queue[str] = queue.Queue()
        request2: queue.Queue[str] = queue.Queue()
        other_requests: queue.Queue[str] = queue.Queue()
        clients = cast(ProcDict, cast(object, {(profile1, contact):       (dead,  request1),
                                               (profile2, contact):       (live2, request2),
                                               (profile1, other_contact):  (live1, other_requests)}))

        events = [('not-an-address', 'invalid', profile1.onion_address),
                  (nick_to_contact_pub_key('Missing').onion_address, 'missing', profile1.onion_address),
                  (contact.onion_address,        'bad-profile', 'not-a-profile'),
                  (contact.onion_address,        'dead', profile1.onion_address),
                  (contact.onion_address,        'live', profile2.onion_address),
                  (other_contact.onion_address, 'scoped', profile1.onion_address)]
        for event in events:
            queues.from_gui_to_sch_group_member_refresh.put(event)

        with mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_client_scheduler.queue_relay_gui_group_refresh_event') as completed:
            process_group_member_refresh_requests(queues, clients)

        self.assertEqual(request2.get_nowait(), 'live')
        self.assertEqual(other_requests.get_nowait(), 'scoped')
        self.assertTrue(request1.empty())
        self.assertEqual(log.call_count, 4)
        self.assertEqual(completed.call_count, 4)
        self.assertTrue(queues.from_gui_to_sch_group_member_refresh.empty())


if __name__ == '__main__':
    unittest.main()
