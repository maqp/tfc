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

import os
import queue
import signal
import subprocess
import tempfile
import unittest

from datetime import datetime, timezone
from functools import partial
from multiprocessing import Process
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, cast
from unittest import mock

import stem
import stem.control

from src.backend.relay.onion_service_manager import OnionServiceState
from src.backend.relay.profile_registry import RelayProfileRegistry
from src.backend.relay.profile_runtime import activate_profile_snapshot
from src.backend.relay.process_onion_service import (
    apply_profile_online_command,
    set_profile_online_state,
    apply_scheduled_profile_policy,
    drain_profile_contact_updates,
    drain_profile_online_commands,
    drain_relay_status_messages,
    monitor_queues,
    OnionServiceControl,
    ProfileTokenSender,
    process_onion_service,
    raise_for_onion_service_control,
    remove_ephemeral_hidden_service,
    Tor,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import ValidationError
from src.common.queues import RelayQueue
from src.common.statics import MonitorQueueSignal, PortNumber, QueueSignal, RelayLimits
from src.common.types_custom import BoolAllowContactRequests, BoolContactIsBlocked, BoolTestRun, IntPortNumberFlask, IntPortNumberTor, StrTorPathToBinary, StrTorPathToControlSocketFile
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord
from tests.factories import nick_to_contact_pub_key, nick_to_key, nick_to_profile_pub_key


NOW = datetime(2026, 9, 20, 12, tzinfo=timezone.utc)


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def contact_registry(*, pending: bool = False) -> RelayProfileRegistry:
    """Create two real profile records sharing Alice for blocking tests."""
    contact = nick_to_contact_pub_key('Alice')
    records = tuple(RelayProfileSetupRecord(
        onion_private_key = OnionServicePrivateKey(nick_to_key(name)),
        buffer_key        = BufferKey(nick_to_key(f'{name}-buffer')),
        confirmation_code = ConfirmationCode.from_hex('ab'),
        desired_online    = True,
        pending_contacts  = (contact,) if pending else (),
        existing_contacts = () if pending else (contact,))
        for name in ('Work', 'Family'))

    ports    = iter((18081, 18082))
    registry = RelayProfileRegistry(lambda: IntPortNumberFlask(next(ports)))
    registry.apply_snapshot(DatagramRelaySetupProfiles(profiles=records,
                                                      allow_contact_requests=BoolAllowContactRequests(False)))
    return registry


class TestTorRuntime(unittest.TestCase):
    """Test startup interruption, controller recovery, filesystem safety, and teardown."""

    def test_local_e2e_connect_uses_router_without_starting_tor(self) -> None:
        """Install the loopback controller and report its readiness to Relay."""
        queues = relay_queues()
        tor = Tor()
        with (mock.patch('src.backend.relay.process_onion_service.LocalE2EController') as controller_type,
              mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status,
              mock.patch.object(tor, 'get_available_port_number') as available):
            self.assertEqual(tor.connect(queues, e2e_test_port_number=19051), 19051)

        controller_type.assert_called_once_with(19051)
        self.assertIs(tor.controller, controller_type.return_value)
        status.assert_called_once_with(queues, 'Setup  70% - Local E2E transport is ready')
        available.assert_not_called()
        self.assertIsNone(tor.tor_process)

    def test_local_e2e_connect_without_status_queue(self) -> None:
        """Allow headless loopback startup without sending a GUI status event."""
        tor = Tor()
        with (mock.patch('src.backend.relay.process_onion_service.LocalE2EController') as controller_type,
              mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status):
            self.assertEqual(tor.connect(e2e_test_port_number=19052), 19052)

        self.assertIs(tor.controller, controller_type.return_value)
        status.assert_not_called()

    def test_control_signal_is_optional_and_preserves_the_requested_command(self) -> None:
        """Ignore absent control input and raise a typed interruption for queued input."""
        raise_for_onion_service_control(None)
        queues = relay_queues()
        raise_for_onion_service_control(queues)
        queues.close_onion_service_signal.put(MonitorQueueSignal.RECONNECT)

        with self.assertRaises(OnionServiceControl) as raised:
            raise_for_onion_service_control(queues)

        self.assertEqual(raised.exception.command, MonitorQueueSignal.RECONNECT)
        self.assertEqual(str(raised.exception),    MonitorQueueSignal.RECONNECT)

    def test_tails_connect_uses_system_controller_and_requested_socks_port(self) -> None:
        """Authenticate the Tails controller without launching a child Tor process."""
        tor        = Tor()
        controller = mock.Mock()
        port       = IntPortNumberTor(19050)
        with mock.patch('src.backend.relay.process_onion_service.platform_is_tails',    return_value=True), \
             mock.patch('src.backend.relay.process_onion_service.Controller.from_port', return_value=controller) as from_port:
            self.assertEqual(tor.connect(port_number=port), port)

        from_port.assert_called_once_with(port=PortNumber.TOR_CONTROL_PORT)
        controller.authenticate.assert_called_once_with()
        self.assertIs(tor.controller, controller)

    def test_child_tor_connect_recovers_socket_closure_and_stale_bootstrap(self) -> None:
        """Reconnect the controller until bootstrap reports Done and publish its version."""
        queues = relay_queues()
        tor    = Tor()
        first  = mock.Mock()
        second = mock.Mock()
        third  = mock.Mock()

        first.get_info.side_effect   = stem.SocketClosed()
        second.get_info.return_value = 'PROGRESS=50 SUMMARY="Loading networkstatus consensus"'
        third.get_info.return_value  = 'PROGRESS=100 SUMMARY="Done"'

        third.get_version.return_value.version_str = '0.4.8.1 (git-test)'

        runtime = SimpleNamespace(name='/tmp/runtime')
        port    = IntPortNumberTor(19050)

        with mock.patch.object(tor, 'get_tor_path', return_value='/usr/bin/tor'), \
             mock.patch.object(tor, 'get_data_directory', return_value=Path('/tmp/data')), \
             mock.patch('src.backend.relay.process_onion_service.tempfile.TemporaryDirectory', return_value=runtime), \
             mock.patch.object(tor, 'launch_tor_process') as launch, \
             mock.patch.object(tor, 'connect_controller', side_effect=(first, second, third)) as connect, \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', side_effect=(0, 16, 17, 17)), \
             mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status:
            self.assertEqual(tor.connect(queues, port), port)

        launch.assert_called_once()
        self.assertEqual(connect.call_count, 3)
        second.close.assert_called_once_with()
        status.assert_called_once_with(queues, 'Setup  70% - Tor 0.4.8.1 is now running')
        self.assertIs(tor.controller, third)

    def test_connect_allocates_a_port_when_caller_omits_it(self) -> None:
        """Select an available port before connecting to the Tails controller."""
        tor        = Tor()
        controller = mock.Mock()
        with mock.patch.object(tor, 'get_available_port_number',                        return_value=IntPortNumberTor(19051)) as available, \
             mock.patch('src.backend.relay.process_onion_service.platform_is_tails',    return_value=True), \
             mock.patch('src.backend.relay.process_onion_service.Controller.from_port', return_value=controller):
            self.assertEqual(tor.connect(), 19051)
        available.assert_called_once_with()

    def test_child_connect_without_gui_waits_through_ordinary_progress(self) -> None:
        """Continue normal bootstrap progress without requiring a Relay queue."""
        tor = Tor()
        controller = mock.Mock()
        controller.get_info.side_effect = ('PROGRESS=50 SUMMARY="Loading"', 'PROGRESS=100 SUMMARY="Done"')
        controller.get_version.return_value.version_str = '0.4.8.2'
        runtime = SimpleNamespace(name='/tmp/runtime')
        with mock.patch.object(tor, 'get_tor_path', return_value='/tor'), \
             mock.patch.object(tor, 'get_data_directory', return_value=Path('/tmp/data')), \
             mock.patch('src.backend.relay.process_onion_service.tempfile.TemporaryDirectory', return_value=runtime), \
             mock.patch.object(tor, 'launch_tor_process'), \
             mock.patch.object(tor, 'connect_controller', return_value=controller), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', side_effect=(0, 1, 1)), \
             mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status:
            self.assertEqual(tor.connect(port_number=IntPortNumberTor(19050)), 19050)
        status.assert_not_called()

    def test_launch_retries_with_backoff_and_escalates_after_deadline(self) -> None:
        """Retry transient launch failures and raise CriticalError after two minutes."""
        tor     = Tor()
        process = mock.Mock()

        launch_path = 'src.backend.relay.process_onion_service.stem.process.launch_tor_with_config'
        with mock.patch(launch_path, side_effect=(OSError('busy'), process)) as launch, \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', side_effect=(0, 1)), \
             mock.patch('src.backend.relay.process_onion_service.time.sleep') as sleep:
            tor.launch_tor_process(IntPortNumberTor(19050),
                                   StrTorPathToControlSocketFile('/tmp/control'),
                                   Path('/tmp/data'), StrTorPathToBinary('/tor'))
        self.assertIs(tor.tor_process, process)
        self.assertEqual(launch.call_count, 2)

        sleep.assert_called_once_with(0.25)
        config = launch.call_args.kwargs['config']
        self.assertEqual(config['DataDirectory'], '/tmp/data')
        self.assertEqual(config['CacheDirectory'], '/tmp/data')
        self.assertEqual(launch.call_args.kwargs['completion_percent'], 0)

        with mock.patch(launch_path, side_effect=OSError('busy')), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', side_effect=(0, 121)), \
             mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
            with self.assertRaisesRegex(ValueError, 'Failed to launch Tor'):
                tor.launch_tor_process(IntPortNumberTor(19050),
                                       StrTorPathToControlSocketFile('/tmp/control'),
                                       Path('/tmp/data'), StrTorPathToBinary('/tor'))

    def test_bootstrap_rejects_exited_tor_and_an_expired_deadline(self) -> None:
        """Abort bootstrap before querying a controller when Tor exits or times out."""
        for exit_code, message in ((1, 'Tor exited before startup completed.'),
                                  (None, 'Tor startup timed out after two minutes.')):
            with self.subTest(exit_code=exit_code):
                tor        = Tor()
                process    = mock.Mock()
                controller = mock.Mock()
                process.poll.return_value = exit_code

                tor.tor_process = process
                with mock.patch('src.backend.relay.process_onion_service.platform_is_tails', return_value=False), \
                     mock.patch.object(tor, 'get_tor_path', return_value='/tor'), \
                     mock.patch.object(tor, 'get_data_directory', return_value=Path('/tmp/data')), \
                     mock.patch('src.backend.relay.process_onion_service.tempfile.TemporaryDirectory'), \
                     mock.patch.object(tor, 'launch_tor_process'), \
                     mock.patch.object(tor, 'connect_controller', return_value=controller), \
                     mock.patch('src.backend.relay.process_onion_service.time.monotonic', side_effect=(0, 121)), \
                     mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
                    with self.assertRaisesRegex(ValueError, message):
                        tor.connect(port_number=IntPortNumberTor(19050))

                process.poll.assert_called_once_with()
                controller.get_info.assert_not_called()

    def test_controller_connection_checks_child_liveness_and_startup_deadline(self) -> None:
        """Connect only while the child is alive and its original deadline remains."""
        cases = ((1,    1,   'Tor exited before startup completed.'),
                 (None, 120, 'Tor startup timed out after two minutes.'),
                 (None, 1,   ''))
        for exit_code, now, message in cases:
            with self.subTest(exit_code=exit_code, now=now):
                process = mock.Mock()
                process.poll.return_value = exit_code
                with mock.patch.object(stem.control.Controller, 'from_socket_file') as connect, \
                     mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=now), \
                     mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
                    if message:
                        with self.assertRaisesRegex(ValueError, message):
                            Tor.connect_controller(StrTorPathToControlSocketFile('/tmp/control'),
                                                   tor_process=process, startup_deadline=120)
                        connect.assert_not_called()
                    else:
                        controller = Tor.connect_controller(StrTorPathToControlSocketFile('/tmp/control'),
                                                            tor_process=process, startup_deadline=120)
                        self.assertIs(controller, connect.return_value)
                        connect.return_value.authenticate.assert_called_once_with()

                process.poll.assert_called_once_with()

    def test_controller_connection_closes_failed_candidate_then_authenticates(self) -> None:
        """Close a failed controller and retry the same control socket."""
        failed                          = mock.Mock()
        failed.authenticate.side_effect = stem.connection.AuthenticationFailure('bad')
        accepted                        = mock.Mock()
        with mock.patch.object(stem.control.Controller, 'from_socket_file', side_effect=(failed, accepted)) as connect, \
             mock.patch('src.backend.relay.process_onion_service.time.sleep') as sleep:
            self.assertIs(Tor.connect_controller(
                StrTorPathToControlSocketFile('/tmp/control')), accepted)
        self.assertEqual(connect.call_count, 2)
        failed.close.assert_called_once_with()
        sleep.assert_called_once_with(0.1)
        accepted.authenticate.assert_called_once_with()

        with mock.patch.object(stem.control.Controller, 'from_socket_file', side_effect=(OSError('missing'), accepted)), \
             mock.patch('src.backend.relay.process_onion_service.time.sleep'):
            self.assertIs(Tor.connect_controller(
                StrTorPathToControlSocketFile('/tmp/control')), accepted)

    def test_stop_closes_resources_and_kills_an_unresponsive_process(self) -> None:
        """Close controller/runtime state and force a child that misses its deadline."""
        tor        = Tor()
        controller = mock.Mock()

        controller.close.side_effect = stem.SocketClosed()

        process = mock.Mock()
        process.wait.side_effect = (subprocess.TimeoutExpired('tor', 3), 0)

        runtime = mock.Mock()

        tor.controller = controller
        tor.tor_process = process
        tor.tor_runtime_directory = runtime
        tor.tor_data_directory = Path('/tmp/data')
        tor.stop()

        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_args_list, [mock.call(timeout=3), mock.call(timeout=3)])

        runtime.cleanup.assert_called_once_with()
        self.assertIsNone(tor.controller)
        self.assertIsNone(tor.tor_process)
        self.assertIsNone(tor.tor_runtime_directory)
        self.assertIsNone(tor.tor_data_directory)

        Tor().stop()

    def test_data_directory_is_private_persistent_and_rejects_unsafe_paths(self) -> None:
        """Reuse a private cache while rejecting symlinks and filesystem failures."""
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch('src.backend.relay.process_onion_service.get_working_dir',
                        return_value=directory):
            path   = Tor.get_data_directory()
            marker = path / 'cached-consensus'
            marker.write_bytes(b'cached')
            path.chmod(0o755)
            self.assertEqual(Tor.get_data_directory(), path)
            self.assertEqual(marker.read_bytes(), b'cached')
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'user_data').mkdir()
            external = root / 'external'
            external.mkdir()
            (root / 'user_data' / 'tor').symlink_to(external, target_is_directory=True)
            with mock.patch('src.backend.relay.process_onion_service.get_working_dir', return_value=directory), \
                 mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
                with self.assertRaisesRegex(ValueError, 'must not be a symbolic link'):
                    Tor.get_data_directory()

        fake_path = mock.MagicMock()
        fake_path.__truediv__.return_value = fake_path
        fake_path.is_symlink.return_value = False
        fake_path.mkdir.side_effect = OSError('denied')
        with mock.patch('src.backend.relay.process_onion_service.Path', return_value=fake_path), \
             mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
            with self.assertRaisesRegex(ValueError, 'Could not create Tor data directory'):
                Tor.get_data_directory()

    def test_data_directory_rejects_a_non_directory_path(self) -> None:
        """Reject an existing ordinary file at the Tor cache location."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'user_data').mkdir()
            (root / 'user_data' / 'tor').write_bytes(b'file')
            with mock.patch('src.backend.relay.process_onion_service.get_working_dir', return_value=directory), \
                 mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
                with self.assertRaisesRegex(ValueError, 'Could not create Tor data directory'):
                    Tor.get_data_directory()

        fake_path                          = mock.MagicMock()
        fake_path.__truediv__.return_value = fake_path
        fake_path.is_symlink.return_value  = False
        fake_path.is_dir.return_value      = False
        with mock.patch('src.backend.relay.process_onion_service.Path', return_value=fake_path), \
             mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
            with self.assertRaisesRegex(ValueError, 'not a directory'):
                Tor.get_data_directory()

    def test_tor_path_and_available_ports_cover_platform_variants(self) -> None:
        """Validate executable discovery plus ordinary and Tails port selection."""
        with mock.patch('src.backend.relay.process_onion_service.shutil.which', return_value='/usr/bin/tor'): self.assertEqual(Tor.get_tor_path(), '/usr/bin/tor')
        with mock.patch('src.backend.relay.process_onion_service.shutil.which', return_value=None):
            with mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError), \
                 self.assertRaisesRegex(ValueError, 'Could not find Tor'):
                Tor.get_tor_path()

        sock = mock.MagicMock()
        sock.__enter__.return_value   = sock
        sock.bind.side_effect         = (OSError('busy'), None)
        sock.getsockname.return_value = ('127.0.0.1', 19050)

        rng = mock.Mock()
        rng.randint.side_effect = (1000, 19050)

        with mock.patch('src.backend.relay.process_onion_service.socket.socket',       return_value=sock), \
             mock.patch('src.backend.relay.process_onion_service.random.SystemRandom', return_value=rng), \
             mock.patch('src.backend.relay.process_onion_service.platform_is_tails',   return_value=False):
            self.assertEqual(Tor.get_available_port_number(), 19050)
        self.assertEqual(sock.bind.call_count, 2)

        sock.bind.side_effect = None
        rng.randint.side_effect = None
        rng.randint.return_value = 19051
        with mock.patch('src.backend.relay.process_onion_service.socket.socket',       return_value=sock), \
             mock.patch('src.backend.relay.process_onion_service.random.SystemRandom', return_value=rng), \
             mock.patch('src.backend.relay.process_onion_service.platform_is_tails',   return_value=True):
            self.assertEqual(Tor.get_available_port_number(), PortNumber.TOR_SOCKS_PORT)

        local = mock.MagicMock()
        local.__enter__.return_value   = local
        local.getsockname.return_value = ('127.0.0.1', 18080)
        with mock.patch('src.backend.relay.process_onion_service.socket.socket', return_value=local):
            self.assertEqual(Tor.get_available_local_port(), 18080)
        local.bind.assert_called_once_with(('127.0.0.1', 0))


class TestProfileOnlineCommands(unittest.TestCase):
    """Test profile state, contact, schedule, and status queue coordination."""

    def setUp(self) -> None:
        """Create typed identities and deterministic queues."""
        self.queues  = relay_queues()
        self.profile = nick_to_profile_pub_key('Work')
        self.contact = nick_to_contact_pub_key('Alice')

    def test_drains_status_messages_in_fifo_order(self) -> None:
        """Return all queued status strings without retaining a duplicate."""
        self.queues.relay_status_messages.put('one')
        self.queues.relay_status_messages.put('two')
        self.assertEqual(drain_relay_status_messages(self.queues), ['one', 'two'])
        self.assertEqual(drain_relay_status_messages(self.queues), [])

    def test_profile_online_command_updates_policy_before_setting_state(self) -> None:
        """Persist a manual override before applying state and contain unknown profiles."""
        manager  = mock.Mock()
        registry = mock.Mock()
        policy   = mock.Mock()
        record   = SimpleNamespace(setup=mock.sentinel.setup)

        registry.get_by_profile_id.return_value = record
        command = DatagramRelayBringProfileOnline(self.profile)
        with mock.patch('src.backend.relay.process_onion_service.datetime') as clock, \
             mock.patch('src.backend.relay.process_onion_service.set_profile_online_state', return_value=True) as apply:
            clock.now.return_value = NOW
            self.assertTrue(apply_profile_online_command(
                manager, self.queues, command, registry, policy))

        policy.set_manual_override.assert_called_once_with(mock.sentinel.setup, True, NOW)
        apply.assert_called_once_with(manager, self.queues, self.profile, True, registry)

        registry.get_by_profile_id.side_effect = ValidationError('unknown')
        self.assertFalse(apply_profile_online_command(
            manager, self.queues, command, registry, policy))

        with mock.patch('src.backend.relay.process_onion_service.set_profile_online_state', return_value=True) as apply:
            self.assertTrue(apply_profile_online_command(manager, self.queues, command))
        apply.assert_called_once_with(manager, self.queues, self.profile, True, None)

    def test_profile_status_always_reports_generation_and_updates_clients_on_changes(self) -> None:
        """Publish observed state while starting clients only for a real transition."""
        manager = mock.Mock()
        manager.status.return_value       = SimpleNamespace(state=OnionServiceState.OFFLINE)
        manager.bring_online.return_value = SimpleNamespace(state=OnionServiceState.ONLINE, generation=3)
        registry = mock.Mock()
        record   = mock.sentinel.record
        registry.get_by_profile_id.return_value = record

        with mock.patch('src.backend.relay.process_onion_service.profile_status_generation', return_value=7), \
             mock.patch('src.backend.relay.process_onion_service.queue_profile_client_state') as clients, \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_profile_status') as gui, \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as tor_gui:
            self.assertTrue(set_profile_online_state(
                manager, self.queues, self.profile, True, registry))

        clients.assert_called_once_with(self.queues, record, online=True)
        status = self.queues.from_onion_to_rxp_profile_statuses.get_nowait()
        self.assertTrue(status.is_online)
        self.assertEqual(status.generation, 7)

        message = f'Profile U:{self.profile.onion_address[:5]} is now online.'
        gui.assert_called_once_with(self.queues, self.profile.onion_address, True, message)
        tor_gui.assert_called_once_with(self.queues, message)

        manager.status.return_value = SimpleNamespace(state=OnionServiceState.ONLINE)
        manager.take_offline.return_value = SimpleNamespace(
            state=OnionServiceState.ONLINE, generation=4)
        with mock.patch('src.backend.relay.process_onion_service.queue_profile_client_state') as clients:
            self.assertTrue(set_profile_online_state(
                manager, self.queues, self.profile, False))
        clients.assert_not_called()

        manager.bring_online.return_value = SimpleNamespace(
            state=OnionServiceState.ONLINE, generation=5)
        with mock.patch('src.backend.relay.process_onion_service.profile_status_generation',
                        return_value=5), \
             mock.patch('src.backend.relay.process_onion_service.queue_profile_client_state') as clients:
            self.assertTrue(set_profile_online_state(
                manager, self.queues, self.profile, True, registry))
        clients.assert_not_called()

    def test_profile_state_change_handles_manager_and_registry_validation_failures(self) -> None:
        """Return false without status output when either identity lookup fails."""
        manager = mock.Mock()
        manager.status.side_effect = ValidationError('unknown')
        self.assertFalse(set_profile_online_state(
            manager, self.queues, self.profile, True))
        self.assertTrue(self.queues.from_onion_to_rxp_profile_statuses.empty())

        manager.status.side_effect = None
        manager.status.return_value       = SimpleNamespace(state=OnionServiceState.OFFLINE)
        manager.bring_online.return_value = SimpleNamespace(state=OnionServiceState.ONLINE, generation=1)

        registry = mock.Mock()
        registry.get_by_profile_id.side_effect = ValidationError('unknown')

        self.assertFalse(set_profile_online_state(manager, self.queues, self.profile, True, registry))
        self.assertTrue(self.queues.from_onion_to_rxp_profile_statuses.empty())

    def test_profile_tor_error_reports_failure_without_publishing_status(self) -> None:
        """Report a failed Tor state change without announcing a profile transition."""
        manager = mock.Mock()
        manager.bring_online.side_effect = stem.ControllerError('disconnected')
        with mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status, \
             mock.patch('src.backend.relay.process_onion_service.queue_profile_client_state') as clients:
            self.assertFalse(set_profile_online_state(manager, self.queues, self.profile, True))

        manager.bring_online.assert_called_once_with(self.profile.onion_address)
        status.assert_called_once_with(
            self.queues, f'Profile U:{self.profile.onion_address[:5]} state change failed: disconnected')
        clients.assert_not_called()
        self.assertTrue(self.queues.from_onion_to_rxp_profile_statuses.empty())

    def test_contact_updates_validate_shape_scope_and_online_client_start(self) -> None:
        """Apply valid adds/removes and suppress malformed or unknown updates."""
        manager  = mock.Mock()
        registry = mock.Mock()
        record   = SimpleNamespace(buffer_key=mock.sentinel.buffer_key)

        registry.get_by_profile_id.return_value = record
        manager.status.return_value = SimpleNamespace(state=OnionServiceState.ONLINE)

        add = mock.Mock()
        add.profile_pub_key = self.profile
        add.onion_pub_key = self.contact
        add.use_user_pubkey_and_contact_ct = mock.sentinel.ciphertext

        remove = mock.Mock()
        remove.profile_pub_key = self.profile
        remove.onion_pub_key = self.contact

        queue_ = self.queues.from_txp_to_onion_profile_contact_updates
        queue_.put((True, True, DatagramRelayRemoveContact(self.contact, self.profile)))
        queue_.put((True, True, add))
        queue_.put((False, False, remove))

        with mock.patch('src.backend.relay.process_onion_service.DatagramRelayAddContact',
                        new=type(add)):
            self.assertEqual(drain_profile_contact_updates(manager, registry, self.queues), 2)

        registry.add_contact.assert_called_once_with(self.profile, self.contact, pending=True)
        registry.remove_contact.assert_called_once_with(self.profile, self.contact)

        command = self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait()
        self.assertEqual(command, (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], True,
                                   mock.sentinel.ciphertext, self.profile,
                                   mock.sentinel.buffer_key, False))

        registry.get_by_profile_id.side_effect = ValidationError('unknown')
        queue_.put((True, False, add))
        with mock.patch('src.backend.relay.process_onion_service.DatagramRelayAddContact',
                        new=type(add)):
            self.assertEqual(drain_profile_contact_updates(manager, registry, self.queues), 0)

    def test_offline_existing_contact_add_is_retained_without_client_command(self) -> None:
        """Store an offline existing contact without scheduling its network client."""
        manager = mock.Mock()
        manager.status.return_value = SimpleNamespace(state=OnionServiceState.OFFLINE)

        registry = mock.Mock()
        registry.get_by_profile_id.return_value = SimpleNamespace(buffer_key=mock.sentinel.key)

        add = mock.Mock()
        add.profile_pub_key = self.profile
        add.onion_pub_key = self.contact

        self.queues.from_txp_to_onion_profile_contact_updates.put((True, False, add))
        with mock.patch('src.backend.relay.process_onion_service.DatagramRelayAddContact', new=type(add)):
            self.assertEqual(drain_profile_contact_updates(manager, registry, self.queues), 1)
        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())

    def test_blocking_revokes_token_and_unblocking_precedes_online_client_restart(self) -> None:
        """Restart pending or existing contacts only after their unblock command."""
        for pending in (False, True):
            for online in (False, True):
                with self.subTest(pending=pending, online=online):
                    registry = contact_registry(pending=pending)
                    manager  = mock.Mock()
                    manager.status.return_value = SimpleNamespace(
                        state=OnionServiceState.ONLINE if online else OnionServiceState.OFFLINE)
                    block   = DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(True))
                    unblock = DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(False))
                    updates  = self.queues.from_txp_to_onion_profile_contact_updates
                    commands = self.queues.from_rec_to_sch_client_contact_mgmt_commands

                    updates.put((False, False, block))
                    self.assertEqual(drain_profile_contact_updates(manager, registry, self.queues), 1)
                    record = registry.get_by_profile_id(self.profile)
                    self.assertEqual(record.blocked_contacts, frozenset({self.contact}))
                    self.assertEqual(registry.get_by_profile_id(nick_to_profile_pub_key('Family')).blocked_contacts,
                                     frozenset())
                    self.assertEqual(self.queues.from_cli_to_onion_url_tokens.get_nowait(),
                                     (self.profile, self.contact, None))
                    self.assertTrue(commands.empty())
                    manager.status.assert_not_called()

                    updates.put((False, False, unblock))
                    self.assertEqual(drain_profile_contact_updates(manager, registry, self.queues), 1)
                    self.assertEqual(registry.get_by_profile_id(self.profile).blocked_contacts, frozenset())
                    self.assertIs(commands.get_nowait(), unblock)
                    if online:
                        self.assertEqual(commands.get_nowait(),
                                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], pending,
                                          None, self.profile, record.buffer_key, False))
                    self.assertTrue(commands.empty())
                    self.assertTrue(updates.empty())
                    self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())
                    manager.status.assert_called_once_with(self.profile.onion_address)

    def test_invalid_blocking_routes_are_skipped_before_a_valid_update(self) -> None:
        """Reject missing contacts and profiles while continuing to drain commands."""
        registry = contact_registry()
        manager  = mock.Mock()
        missing_contact = DatagramBlockContact(self.profile, nick_to_contact_pub_key('Missing'),
                                               BoolContactIsBlocked(True))
        missing_profile = DatagramBlockContact(nick_to_profile_pub_key('Missing'), self.contact,
                                               BoolContactIsBlocked(False))
        block = DatagramBlockContact(self.profile, self.contact, BoolContactIsBlocked(True))
        for datagram in (missing_contact, missing_profile, block):
            self.queues.from_txp_to_onion_profile_contact_updates.put((False, False, datagram))

        self.assertEqual(drain_profile_contact_updates(manager, registry, self.queues), 1)
        self.assertEqual(registry.get_by_profile_id(self.profile).blocked_contacts, frozenset({self.contact}))
        self.assertEqual(registry.get_by_profile_id(nick_to_profile_pub_key('Family')).blocked_contacts, frozenset())
        self.assertEqual(self.queues.from_cli_to_onion_url_tokens.get_nowait(), (self.profile, self.contact, None))
        self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())
        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())
        self.assertTrue(self.queues.from_txp_to_onion_profile_contact_updates.empty())
        manager.status.assert_not_called()

    def test_drain_profile_online_commands_counts_successes(self) -> None:
        """Preserve arrival order and count only commands accepted by the manager."""
        self.queues.from_txp_to_onion_profile_online_commands.put(mock.sentinel.one)
        self.queues.from_txp_to_onion_profile_online_commands.put(mock.sentinel.two)
        with mock.patch('src.backend.relay.process_onion_service.apply_profile_online_command', side_effect=(True, False)) as apply:
            self.assertEqual(drain_profile_online_commands(
                mock.sentinel.manager, self.queues), 1)
        self.assertEqual([call.args[2] for call in apply.call_args_list],
                         [mock.sentinel.one, mock.sentinel.two])

    def test_scheduled_policy_applies_each_changed_decision(self) -> None:
        """Evaluate all records at one timestamp and count successful transitions."""
        registry = mock.Mock()
        registry.records.return_value = (SimpleNamespace(setup=mock.sentinel.one),
                                         SimpleNamespace(setup=mock.sentinel.two))
        decisions = (SimpleNamespace(profile_pub_key=self.profile, online=True),
                     SimpleNamespace(profile_pub_key=nick_to_profile_pub_key('Personal'), online=False))

        policy = mock.Mock()
        policy.evaluate.return_value = decisions

        with mock.patch('src.backend.relay.process_onion_service.set_profile_online_state',
                        side_effect=(True, False)) as apply:
            self.assertEqual(apply_scheduled_profile_policy(
                mock.sentinel.manager, registry, self.queues, policy, NOW), 1)

        policy.evaluate.assert_called_once_with((mock.sentinel.one, mock.sentinel.two), NOW)
        self.assertEqual(apply.call_count, 2)


class TestOnionQueueMonitor(unittest.TestCase):
    """Test circuit snapshots, token delivery, profile refresh, and shutdown commands."""

    def setUp(self) -> None:
        """Create deterministic queues and Tor/manager collaborators."""
        self.queues         = relay_queues()
        self.tor            = mock.Mock()
        self.tor.controller = mock.sentinel.controller
        self.manager        = mock.Mock()

    def test_hidden_circuits_skip_tor_queries_and_drain_activity(self) -> None:
        """Skip both circuit collectors on Tails and when the source override is enabled."""
        for is_tails, always_hide in ((True, False), (False, True)):
            with self.subTest(is_tails=is_tails, always_hide=always_hide):
                queues = relay_queues()
                queues.from_sch_to_onion_socks_auth.put(('user', 'profile', 'contact'))
                queues.from_srv_to_onion_contact_activity.put(('profile', 'contact'))
                queues.close_onion_service_signal.put(MonitorQueueSignal.EXIT)

                with (
                    mock.patch('src.backend.relay.process_onion_service.platform_is_tails', return_value=is_tails),
                    mock.patch('src.backend.relay.process_onion_service.ALWAYS_HIDE_TOR_CIRCUITS', always_hide),
                    mock.patch('src.backend.relay.process_onion_service.time.sleep'),
                    mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=2),
                    mock.patch('src.backend.relay.process_onion_service.collect_contact_circuits') as collect_contacts,
                    mock.patch('src.backend.relay.process_onion_service.collect_onion_service_circuits') as collect_services,
                ):
                    result = monitor_queues(self.tor, self.manager, queues)

                self.assertEqual(result, MonitorQueueSignal.EXIT)
                collect_contacts.assert_not_called()
                collect_services.assert_not_called()
                self.assertTrue(queues.relay_gui_onion_circuits.empty())
                self.assertTrue(queues.from_sch_to_onion_socks_auth.empty())
                self.assertTrue(queues.from_srv_to_onion_contact_activity.empty())

    def test_default_monitor_collects_authenticated_contacts_and_delivers_tokens(self) -> None:
        """Correlate SOCKS/activity identities, suppress duplicate snapshots, and stop on exit."""
        sender  = mock.Mock()
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')

        self.queues.from_sch_to_onion_socks_auth.put(('user', 'profile', 'contact'))
        self.queues.from_srv_to_onion_contact_activity.put(('profile', 'contact'))
        self.queues.from_cli_to_onion_url_tokens.put((profile, contact, 'token'))
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.EXIT)

        snapshot = (mock.sentinel.circuit,)

        def replace(identities      : dict[str, tuple[str, str]],
                    username        : str,
                    profile_address : str,
                    contact_address : str,
                    ) -> None:
            """Mirror the identity helper while exposing its exact call arguments."""
            identities[username] = (profile_address, contact_address)

        with mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=2), \
             mock.patch('src.backend.relay.process_onion_service.replace_socks_auth_identity', side_effect=replace) as replace_identity, \
             mock.patch('src.backend.relay.process_onion_service.collect_contact_circuits', return_value=snapshot) as collect, \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_online_commands'), \
             mock.patch('src.backend.relay.process_onion_service.drain_relay_status_messages'):
            result = monitor_queues(self.tor, self.manager, self.queues,
                                    profile_token_senders=cast(dict[str, ProfileTokenSender],
                                                               cast(object, {profile.onion_address: sender})))

        self.assertEqual(result, MonitorQueueSignal.EXIT)

        replace_identity.assert_called_once_with(mock.ANY, 'user', 'profile', 'contact')
        self.assertEqual(collect.call_args.args[4], (('profile', 'contact'),))

        sender.send.assert_called_once_with((contact, 'token'))
        self.assertEqual(self.queues.relay_gui_onion_circuits.get_nowait(), snapshot)
        self.manager.shutdown.assert_called_once_with()
        self.tor.stop.assert_called_once_with()
        self.assertEqual(self.queues.to_process_monitor.get_nowait(), MonitorQueueSignal.EXIT)

    def test_contact_activity_drain_preserves_events_beyond_the_iteration_limit(self) -> None:
        """Bound contact activity work so a queued exit command can still run."""
        # Prefill work that concurrent HTTP workers could replenish during the drain.
        activity = queue.Queue[tuple[str, str]]()
        self.queues.from_sch_to_onion_socks_auth.put(('user', 'profile', 'first'))
        for _ in range(RelayLimits.CIRCUIT_ACTIVITY_QUEUE_SIZE):
            activity.put(('profile', 'first'))
        activity.put(('profile', 'second'))
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.EXIT)
        with mock.patch.object(self.queues, 'from_srv_to_onion_contact_activity', activity), \
             mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=2), \
             mock.patch('src.backend.relay.process_onion_service.collect_contact_circuits', return_value=()) as collect:
            result = monitor_queues(self.tor, self.manager, self.queues)

        self.assertEqual(result, MonitorQueueSignal.EXIT)
        self.assertEqual(collect.call_args.args[4], (('profile', 'first'),))
        self.assertEqual(activity.get_nowait(), ('profile', 'second'))
        self.assertTrue(activity.empty())
        self.manager.shutdown.assert_called_once_with()
        self.tor.stop.assert_called_once_with()

    def test_default_monitor_uses_service_snapshot_without_socks_identities(self) -> None:
        """Collect online Onion Service circuits when no contact identity is known."""
        self.manager.statuses.return_value = (
            SimpleNamespace(onion_address='online', state=OnionServiceState.ONLINE),
            SimpleNamespace(onion_address='offline', state=OnionServiceState.OFFLINE)
        )
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.EXIT)
        with mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=2), \
             mock.patch('src.backend.relay.process_onion_service.collect_onion_service_circuits', return_value=()) as collect, \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_online_commands'), \
             mock.patch('src.backend.relay.process_onion_service.drain_relay_status_messages'):
            monitor_queues(self.tor, self.manager, self.queues)
        collect.assert_called_once_with(mock.sentinel.controller, ('online',), mock.ANY)

    def test_profile_monitor_applies_updates_policy_refresh_and_reconnect(self) -> None:
        """Use registry routes, reconcile setup, and publish offline reconnect status."""
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')

        registry = mock.Mock()
        registry.client_routes.return_value = ((profile, contact),)
        record = mock.sentinel.record
        registry.get.return_value = record

        policy = mock.Mock()

        self.queues.from_rec_to_onion_service_process_profile_setup_data.put(mock.sentinel.snapshot)
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.RECONNECT)
        self.manager.prepare_reconnect.return_value = (
            SimpleNamespace(onion_address=profile.onion_address, generation=3),)
        processes : dict[str, Process]            = {}
        senders   : dict[str, ProfileTokenSender] = {}
        with mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=2), \
             mock.patch('src.backend.relay.process_onion_service.collect_contact_circuits', return_value=()), \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_contact_updates') as contacts, \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_online_commands') as drain_online_commands, \
             mock.patch('src.backend.relay.process_onion_service.apply_scheduled_profile_policy') as schedule, \
             mock.patch('src.backend.relay.process_onion_service.apply_profile_policy_to_snapshot', return_value=mock.sentinel.effective), \
             mock.patch('src.backend.relay.process_onion_service.reconcile_profile_snapshot') as reconcile, \
             mock.patch('src.backend.relay.process_onion_service.profile_status_generation', return_value=8), \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status, \
             mock.patch('src.backend.relay.process_onion_service.drain_relay_status_messages'):
            result = monitor_queues(self.tor, self.manager, self.queues, registry,
                                    IntPortNumberTor(19050),
                                    processes, senders, policy)

        self.assertEqual(result, MonitorQueueSignal.RECONNECT)
        contacts.assert_called_once_with(self.manager, registry, self.queues)
        drain_online_commands.assert_called_once_with(self.manager, self.queues, registry, policy)
        schedule.assert_called_once_with(self.manager, registry, self.queues, policy)
        reconcile.assert_called_once_with(mock.sentinel.effective, registry, self.manager,
                                          self.queues,
                                          IntPortNumberTor(19050), processes,
                                          profile_token_senders=senders)

        status.assert_called_once_with(self.queues, 'Relay profile configuration updated.')
        offline = self.queues.from_onion_to_rxp_profile_statuses.get_nowait()
        self.assertFalse(offline.is_online)
        self.assertEqual(offline.generation, 8)
        self.manager.shutdown.assert_not_called()

    def test_refresh_failure_and_broken_token_sender_are_contained(self) -> None:
        """Continue to shutdown after token transport and profile refresh failures."""
        profile = nick_to_profile_pub_key('Work')
        contact = nick_to_contact_pub_key('Alice')

        sender = mock.Mock()
        sender.send.side_effect = BrokenPipeError

        registry = mock.Mock()
        registry.get_by_profile_id.return_value.blocked_contacts = frozenset()
        registry.client_routes.return_value = ()
        self.queues.from_cli_to_onion_url_tokens.put((profile, contact, 'token'))
        self.queues.from_cli_to_onion_url_tokens.put((nick_to_profile_pub_key('Personal'), contact, 'ignored'))
        self.queues.from_rec_to_onion_service_process_profile_setup_data.put(mock.sentinel.snapshot)
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.EXIT)

        with mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=0), \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_contact_updates'), \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_online_commands'), \
             mock.patch('src.backend.relay.process_onion_service.reconcile_profile_snapshot', side_effect=OSError('bad snapshot')), \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status, \
             mock.patch('src.backend.relay.process_onion_service.drain_relay_status_messages'):
            monitor_queues(self.tor, self.manager, self.queues, registry,
                           IntPortNumberTor(19050), {},
                           cast(dict[str, ProfileTokenSender], cast(object, {profile.onion_address: sender})))

        sender.send.assert_called_once_with((contact, 'token'))
        status.assert_called_once_with(self.queues, 'Relay profile update failed: bad snapshot')

    def test_late_tokens_for_blocked_contact_are_revoked_only_in_owning_profile(self) -> None:
        """Drop unknown profile updates and suppress stale tokens after blocking."""
        registry = contact_registry()
        profile  = nick_to_profile_pub_key('Work')
        other    = nick_to_profile_pub_key('Family')
        contact  = nick_to_contact_pub_key('Alice')
        registry.set_contact_blocked(profile, contact, blocked=True)
        blocked_sender = mock.create_autospec(ProfileTokenSender, instance=True)
        other_sender   = mock.create_autospec(ProfileTokenSender, instance=True)

        senders: dict[str, ProfileTokenSender] = {profile.onion_address: blocked_sender,
                                                  other.onion_address: other_sender}
        for owner, token in ((nick_to_profile_pub_key('Missing'), 'ignored'),
                             (profile, 'late-token'), (other, 'valid-token'), (profile, None)):
            self.queues.from_cli_to_onion_url_tokens.put((owner, contact, token))
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.EXIT)

        with mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=2), \
             mock.patch('src.backend.relay.process_onion_service.collect_contact_circuits', return_value=()):
            result = monitor_queues(self.tor, self.manager, self.queues, registry,
                                    profile_token_senders=senders)

        self.assertEqual(result, MonitorQueueSignal.EXIT)
        self.assertEqual(blocked_sender.send.call_args_list, [mock.call((contact, None)), mock.call((contact, None))])
        other_sender.send.assert_called_once_with((contact, 'valid-token'))
        self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())
        self.assertEqual(registry.get_by_profile_id(profile).blocked_contacts, frozenset({contact}))
        self.assertEqual(registry.get_by_profile_id(other).blocked_contacts, frozenset())
        self.manager.shutdown.assert_called_once_with()
        self.tor.stop.assert_called_once_with()

    def test_socket_closure_shuts_down_manager_and_tor(self) -> None:
        """Treat controller closure as terminal and clean up both layers."""
        with mock.patch('src.backend.relay.process_onion_service.time.sleep',
                        side_effect=stem.SocketClosed()):
            self.assertIsNone(monitor_queues(self.tor, self.manager, self.queues))
        self.manager.shutdown.assert_called_once_with()
        self.tor.stop.assert_called_once_with()

    def test_keyboard_interrupt_is_ignored_before_next_successful_iteration(self) -> None:
        """Resume monitoring after a local interrupt and then process shutdown."""
        self.queues.close_onion_service_signal.put(MonitorQueueSignal.EXIT)
        calls = 0

        def sleep(_delay: float) -> None:
            """Interrupt only the first monitor iteration."""
            nonlocal calls
            calls += 1
            if calls == 1:
                raise KeyboardInterrupt

        with mock.patch('src.backend.relay.process_onion_service.time.sleep', side_effect=sleep), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', return_value=0), \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_online_commands'), \
             mock.patch('src.backend.relay.process_onion_service.drain_relay_status_messages'):
            self.assertEqual(monitor_queues(self.tor, self.manager, self.queues),
                             MonitorQueueSignal.EXIT)

    def test_unchanged_snapshot_is_not_republished_before_next_iteration(self) -> None:
        """Publish a circuit snapshot once and keep polling until a control command arrives."""
        self.manager.statuses.return_value = ()
        profile = nick_to_profile_pub_key('Work')
        self.manager.prepare_reconnect.return_value = (SimpleNamespace(onion_address=profile.onion_address, generation=4),)
        snapshot = (mock.sentinel.circuit,)
        calls = 0

        def collect(*_args: object) -> tuple[object, ...]:
            """Return a stable snapshot and request reconnect after its duplicate."""
            nonlocal calls
            calls += 1
            if calls == 2:
                self.queues.close_onion_service_signal.put(MonitorQueueSignal.RECONNECT)
            return snapshot

        with mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.time.monotonic', side_effect=(2, 4)), \
             mock.patch('src.backend.relay.process_onion_service.collect_onion_service_circuits', side_effect=collect), \
             mock.patch('src.backend.relay.process_onion_service.drain_profile_online_commands'), \
             mock.patch('src.backend.relay.process_onion_service.drain_relay_status_messages'):
            self.assertEqual(monitor_queues(self.tor, self.manager, self.queues),
                             MonitorQueueSignal.RECONNECT)
        self.assertEqual(calls, 2)
        self.assertEqual(self.queues.relay_gui_onion_circuits.get_nowait(), snapshot)
        self.assertTrue(self.queues.relay_gui_onion_circuits.empty())

        offline = self.queues.from_onion_to_rxp_profile_statuses.get_nowait()
        self.assertFalse(offline.is_online)
        self.assertEqual(offline.generation, 4)


class TestOnionServiceProcess(unittest.TestCase):
    """Test profile startup, control interruption, reconnect, and signal cleanup."""

    def setUp(self) -> None:
        """Create deterministic Relay queues."""
        self.queues = relay_queues()

    def test_sigterm_handler_ignores_repeat_and_cleans_started_resources(self) -> None:
        """Ignore repeated SIGTERM and exit without running atexit callbacks."""
        handlers = []

        def install(signum: int, handler: Callable[[int, object], None]) -> None:
            """Invoke the first installed termination handler immediately."""
            handlers.append((signum, handler))
            if len(handlers) == 1:
                handler(signum, None)

        with mock.patch('src.backend.relay.process_onion_service.signal.signal', side_effect=install), \
             mock.patch('src.backend.relay.process_onion_service.active_children', return_value=()), \
             mock.patch('src.backend.relay.process_onion_service.os._exit', side_effect=SystemExit(0)) as exit_process:
            with self.assertRaises(SystemExit) as raised:
                process_onion_service(self.queues, BoolTestRun(True))
        self.assertEqual(raised.exception.code, 0)
        exit_process.assert_called_once_with(0)
        self.assertEqual(handlers, [(signal.SIGTERM, handlers[0][1]),
                                    (signal.SIGTERM, signal.SIG_IGN)])

    def test_sigterm_after_startup_shuts_down_manager_and_tor(self) -> None:
        """Invoke the installed handler after startup and clean both active layers."""
        installed = []

        tor = mock.Mock(controller=mock.sentinel.controller)
        tor.connect.return_value = IntPortNumberTor(19050)

        manager = mock.Mock()
        manager.bring_online.return_value = SimpleNamespace(generation=1)
        manager.statuses.return_value     = (SimpleNamespace(state=OnionServiceState.ONLINE),)
        untracked_server = mock.Mock()
        untracked_server.is_alive.return_value = True

        def install(_signum: int, handler: Callable[[int, object], None]) -> None:
            """Capture the worker termination handler for later invocation."""
            installed.append(handler)

        def interrupt(*_args: object, **_kwargs: object) -> None:
            """Invoke the captured handler after Onion Service setup completes."""
            installed[0](signal.SIGTERM, None)

        with mock.patch('src.backend.relay.process_onion_service.signal.signal', side_effect=install), \
             mock.patch('src.backend.relay.process_onion_service.active_children', return_value=(untracked_server,)), \
             mock.patch('src.backend.relay.process_onion_service.os._exit', side_effect=SystemExit(0)) as exit_process, \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.MultiOnionServiceManager', return_value=manager), \
             mock.patch('src.backend.relay.process_onion_service.activate_profile_snapshot', return_value=()), \
             mock.patch('src.backend.relay.process_onion_service.monitor_queues', side_effect=interrupt):

            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.return_value = tor

            with self.assertRaises(SystemExit):
                process_onion_service(self.queues, BoolTestRun(True))

        manager.shutdown.assert_called_once_with()
        tor.stop.assert_called_once_with()
        untracked_server.terminate.assert_called_once_with()
        untracked_server.join.assert_called_once_with(timeout=1.0)
        exit_process.assert_called_once_with(0)

    def test_launch_test_starts_two_profiles_with_reciprocal_pending_contacts(self) -> None:
        """Publish both test clients and allow their requests to reach the GUI."""
        tor = mock.Mock(controller=mock.sentinel.controller)
        tor.connect.return_value = IntPortNumberTor(19050)
        manager = mock.Mock()
        manager.bring_online.return_value = SimpleNamespace(generation=1)
        manager.statuses.return_value = (
            SimpleNamespace(state=OnionServiceState.ONLINE),
            SimpleNamespace(state=OnionServiceState.ONLINE),
        )
        server_factory = mock.Mock(side_effect=(mock.Mock(), mock.Mock()))
        activate = partial(activate_profile_snapshot, process_factory=server_factory)
        with (mock.patch('src.backend.relay.process_onion_service.signal.signal'),
              mock.patch('src.backend.relay.process_onion_service.Tor', return_value=tor) as tor_type,
              mock.patch('src.backend.relay.process_onion_service.MultiOnionServiceManager', return_value=manager),
              mock.patch('src.backend.relay.process_onion_service.monitor_queues', return_value=MonitorQueueSignal.EXIT),
              mock.patch('src.backend.relay.process_onion_service.activate_profile_snapshot', side_effect=activate)):
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.get_available_local_port.side_effect = (IntPortNumberFlask(18080), IntPortNumberFlask(18081))
            process_onion_service(self.queues, BoolTestRun(True))

        self.assertEqual(server_factory.call_count, 2)
        profiles = self.queues.relay_gui_profiles.get_nowait()
        first, second = (profile[0] for profile in profiles)
        self.assertNotEqual(first, second)
        self.assertEqual(manager.bring_online.call_args_list, [mock.call(first), mock.call(second)])

        client_commands = self.queues.from_rec_to_sch_client_contact_mgmt_commands
        url_token_keys = client_commands.get_nowait()
        assert isinstance(url_token_keys, dict)
        self.assertEqual({key.onion_address for key in url_token_keys}, {first, second})
        routes = set()
        for _ in range(2):
            route = client_commands.get_nowait()
            assert isinstance(route, tuple)
            command, contacts, pending, _, owner, _, _ = route
            self.assertEqual(command, QueueSignal.RP_ADD_CONTACT_HEADER)
            self.assertTrue(pending)
            routes.add((owner.onion_address, tuple(contact.onion_address for contact in contacts)))
        self.assertEqual(routes, {(first, (second,)), (second, (first,))})
        self.assertEqual(self.queues.from_tor_to_sch_client_tor_data.get_nowait()[0], 19050)
        self.assertFalse(self.queues.from_txp_to_cli_buffer_key.empty())
        self.assertTrue(self.queues.from_rec_to_crm_contact_list_mgmt.empty())
        self.assertTrue(self.queues.relay_gui_contact_updates.empty())
        self.assertTrue(self.queues.relay_gui_profile_buffer_keys.empty())

    def test_startup_control_exit_and_interrupt_return_without_publication(self) -> None:
        """Forward terminal startup control and return cleanly on keyboard input."""
        tor = mock.Mock()
        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.time.sleep') as sleep:
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.return_value = tor
            tor.connect.side_effect = OnionServiceControl(MonitorQueueSignal.EXIT)
            process_onion_service(self.queues, BoolTestRun(True))

        tor.stop.assert_called_once_with()
        self.assertEqual(self.queues.to_process_monitor.get_nowait(), MonitorQueueSignal.EXIT)
        sleep.assert_called_once_with(5)

        tor.connect.side_effect = KeyboardInterrupt
        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.Tor', return_value=tor) as tor_type:
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            process_onion_service(relay_queues(), BoolTestRun(True))

        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.time.sleep'):
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.side_effect = OnionServiceControl(MonitorQueueSignal.EXIT)
            queues = relay_queues()
            process_onion_service(queues, BoolTestRun(True))
        self.assertEqual(queues.to_process_monitor.get_nowait(), MonitorQueueSignal.EXIT)

    def test_fatal_startup_failure_cleans_up_children_and_raises_the_error(self) -> None:
        """Reap profile servers and stop any constructed Tor after fatal startup errors."""
        for during_connect in (False, True):
            for failure in (ValueError('startup failed'), SystemExit(1)):
                with self.subTest(during_connect=during_connect, failure=type(failure)):
                    tor   = mock.Mock()
                    child = mock.Mock()
                    child.is_alive.return_value = True
                    with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
                         mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
                         mock.patch('src.backend.relay.process_onion_service.active_children', return_value=(child,)), \
                         mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
                        tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
                        if during_connect:
                            tor_type.return_value = tor
                            tor.connect.side_effect = failure
                        else:
                            tor_type.side_effect = failure

                        with self.assertRaises(type(failure)) as raised:
                            process_onion_service(self.queues, BoolTestRun(True))

                    self.assertIs(raised.exception, failure)
                    child.terminate.assert_called_once_with()
                    child.join.assert_called_once_with(timeout=1.0)
                    if during_connect:
                        tor.stop.assert_called_once_with()
                    else:
                        tor.stop.assert_not_called()
                    self.assertTrue(self.queues.relay_gui_profiles.empty())
                    self.assertTrue(self.queues.from_tor_to_sch_client_tor_data.empty())

    def test_reconnect_control_restarts_tor_before_successful_startup(self) -> None:
        """Retry startup after a reconnect interruption and label the second attempt."""
        first                     = mock.Mock()
        first.connect.side_effect = OnionServiceControl(MonitorQueueSignal.RECONNECT)

        second = mock.Mock()
        second.controller = mock.sentinel.controller
        second.connect.return_value = IntPortNumberTor(19050)

        manager = mock.Mock()
        manager.bring_online.return_value = SimpleNamespace(generation=1)
        manager.statuses.return_value = (SimpleNamespace(state=OnionServiceState.ONLINE),)

        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.MultiOnionServiceManager', return_value=manager), \
             mock.patch('src.backend.relay.process_onion_service.monitor_queues', return_value=MonitorQueueSignal.EXIT), \
             mock.patch('src.backend.relay.process_onion_service.activate_profile_snapshot', return_value=()), \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_tor_status') as status:
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.side_effect = (first, second)
            process_onion_service(self.queues, BoolTestRun(True))

        first.stop.assert_called_once_with()
        self.assertIn(mock.call(self.queues, 'Setup  10% - Reconnecting Tor...'),
                      status.call_args_list)

    def test_e2e_profile_setup_reads_controlled_policy_clock(self) -> None:
        """Pass the loopback test clock to profile policy before starting Tor."""
        queues = relay_queues()
        queues.from_rec_to_onion_service_process_profile_setup_data.put(mock.sentinel.wire_snapshot)

        with tempfile.TemporaryDirectory() as directory:
            clock = Path(directory) / 'policy_clock'
            clock.write_text(NOW.isoformat(), encoding='ascii')
            with mock.patch.dict(os.environ, {'TFC_E2E_POLICY_CLOCK': str(clock)}), \
                 mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
                 mock.patch('src.backend.relay.process_onion_service.apply_profile_policy_to_snapshot',
                            return_value=SimpleNamespace(profiles=())) as apply_policy, \
                 mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
                with self.assertRaisesRegex(ValueError, 'contained no profiles'):
                    process_onion_service(queues, BoolTestRun(False),
                                          e2e_test_port_number=19051)

        apply_policy.assert_called_once_with(mock.sentinel.wire_snapshot, mock.ANY,
                                             login=True, timestamp=NOW)

    def test_profile_snapshot_starts_servers_reconnects_and_cleans_processes(self) -> None:
        """Activate every profile, republish it after reconnect, and close child resources."""
        profile_a = nick_to_profile_pub_key('Work')
        profile_b = nick_to_profile_pub_key('Personal')
        private_a = OnionServicePrivateKey(b'\x31' * 32)
        private_b = OnionServicePrivateKey(b'\x32' * 32)

        setup_a  = SimpleNamespace(onion_private_key=private_a, buffer_key=mock.sentinel.key_a, confirmation_code=mock.sentinel.code_a, desired_online=True)
        setup_b  = SimpleNamespace(onion_private_key=private_b, buffer_key=mock.sentinel.key_b, confirmation_code=mock.sentinel.code_b, desired_online=False)
        snapshot = SimpleNamespace(profiles=(setup_a, setup_b))

        profile_queue = mock.Mock()
        profile_queue.qsize.side_effect = (0, 1)
        profile_queue.get.return_value = mock.sentinel.wire_snapshot
        self.queues.from_rec_to_onion_service_process_profile_setup_data = profile_queue

        first_tor  = mock.Mock(controller=mock.sentinel.controller_one)
        second_tor = mock.Mock(controller=mock.sentinel.controller_two)

        first_tor.connect.return_value  = IntPortNumberTor(19050)
        second_tor.connect.return_value = IntPortNumberTor(19050)

        manager = mock.Mock()
        manager.statuses.return_value = (SimpleNamespace(state=OnionServiceState.ONLINE),
                                         SimpleNamespace(state=OnionServiceState.OFFLINE),)
        manager.reconnect.return_value = (SimpleNamespace(onion_address=profile_a.onion_address, generation=3),)

        registry = mock.Mock()
        record_a = SimpleNamespace(onion_address=profile_a.onion_address, profile_pub_key=profile_a)
        record_b = SimpleNamespace(onion_address=profile_b.onion_address, profile_pub_key=profile_b)

        registry.records.return_value = (record_a, record_b)
        registry.get.return_value = record_a
        alive = mock.Mock()
        alive.is_alive.return_value = True
        stopped = mock.Mock()
        stopped.is_alive.return_value = False
        sender = mock.Mock()

        def activate(*_args                : object,
                     profile_token_senders : dict[str, ProfileTokenSender],
                     **_kwargs             : object,
                     ) -> tuple[mock.Mock, mock.Mock]:
            """Register one token sender and return both live and stopped children."""
            profile_token_senders[profile_a.onion_address] = cast(ProfileTokenSender, cast(object, sender))
            return alive, stopped

        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.apply_profile_policy_to_snapshot', return_value=snapshot) as apply_policy, \
             mock.patch('src.backend.relay.process_onion_service.time.sleep'), \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.MultiOnionServiceManager', return_value=manager), \
             mock.patch('src.backend.relay.process_onion_service.RelayProfileRegistry', return_value=registry), \
             mock.patch('src.backend.relay.process_onion_service.activate_profile_snapshot', side_effect=activate), \
             mock.patch('src.backend.relay.process_onion_service.monitor_queues', side_effect=(MonitorQueueSignal.RECONNECT, MonitorQueueSignal.EXIT)), \
             mock.patch('src.backend.relay.process_onion_service.profile_status_generation', return_value=9), \
             mock.patch('src.backend.relay.process_onion_service.queue_relay_gui_profile_status'):
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.get_available_local_port.return_value  = IntPortNumberFlask(18081)
            tor_type.side_effect = (first_tor, second_tor)
            process_onion_service(self.queues, BoolTestRun(False))

        apply_policy.assert_called_once_with(mock.sentinel.wire_snapshot, mock.ANY,
                                             login=True, timestamp=None)
        self.assertEqual(self.queues.from_rec_to_diff_comp_public_keys.get_nowait(), profile_a)
        self.assertEqual(self.queues.from_rec_to_diff_comp_public_keys.get_nowait(), profile_b)

        alive.terminate.assert_called_once_with()
        stopped.terminate.assert_not_called()
        alive.join.assert_called_once_with(timeout=1.0)
        stopped.join.assert_called_once_with(timeout=1.0)
        sender.close.assert_called_once_with()

        online = self.queues.from_onion_to_rxp_profile_statuses.get_nowait()
        self.assertTrue(online.is_online)
        self.assertEqual(online.generation, 9)

    def test_profile_setup_rejects_empty_snapshot_and_starts_without_a_global_url_key(self) -> None:
        """Reject empty setup and let the profile registry own URL-token keys."""
        with (mock.patch('src.backend.relay.process_onion_service.signal.signal'),
              mock.patch('src.backend.relay.process_onion_service.apply_profile_policy_to_snapshot',
                         return_value=SimpleNamespace(profiles=())),
              mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError)):
            queues = relay_queues()
            queues.from_rec_to_onion_service_process_profile_setup_data.put(mock.sentinel.snapshot)
            with self.assertRaisesRegex(ValueError, 'contained no profiles'):
                process_onion_service(queues, BoolTestRun(False))

        setup = SimpleNamespace(onion_private_key = OnionServicePrivateKey(b'\x33' * 32),
                                buffer_key        = mock.sentinel.key,
                                confirmation_code = mock.sentinel.code,
                                desired_online    = True)
        snapshot = SimpleNamespace(profiles=(setup,))
        tor      = mock.Mock(controller=mock.sentinel.controller)

        tor.connect.return_value = IntPortNumberTor(19050)

        queues = relay_queues()
        queues.from_rec_to_onion_service_process_profile_setup_data.put(mock.sentinel.snapshot)
        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.apply_profile_policy_to_snapshot', return_value=snapshot), \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.activate_profile_snapshot', return_value=()) as activate, \
             mock.patch('src.backend.relay.process_onion_service.monitor_queues', return_value=MonitorQueueSignal.EXIT), \
             mock.patch('src.backend.relay.process_onion_service.RelayProfileRegistry') as registry:
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.return_value = tor
            registry.return_value.records.return_value = ()
            process_onion_service(queues, BoolTestRun(False))

        activate.assert_called_once_with(snapshot, registry.return_value, mock.ANY,
                                         queues, IntPortNumberTor(19050), profile_token_senders={}, test_run=False)

    def test_socket_closure_during_publication_stops_tor(self) -> None:
        """Stop the active Tor process when service publication loses its controller."""
        tor = mock.Mock(controller=mock.sentinel.controller)
        tor.connect.return_value = IntPortNumberTor(19050)

        manager = mock.Mock()
        manager.register.side_effect = stem.SocketClosed()
        activate = partial(activate_profile_snapshot, process_factory=mock.Mock())
        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.MultiOnionServiceManager', return_value=manager), \
             mock.patch('src.backend.relay.process_onion_service.activate_profile_snapshot', side_effect=activate):
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.get_available_local_port.side_effect    = (IntPortNumberFlask(18080), IntPortNumberFlask(18081))
            tor_type.return_value                           = tor
            process_onion_service(self.queues, BoolTestRun(True))
        tor.stop.assert_called_once_with()

    def test_missing_tor_runtime_components_raise_critical_error(self) -> None:
        """Reject a Tor wrapper without its process result or authenticated controller."""
        tor_instance = SimpleNamespace(controller=None, connect=mock.Mock(return_value=19050))
        with mock.patch('src.backend.relay.process_onion_service.signal.signal'), \
             mock.patch('src.backend.relay.process_onion_service.Tor') as tor_type, \
             mock.patch('src.backend.relay.process_onion_service.CriticalError', ValueError):
            tor_type.get_available_port_number.return_value = IntPortNumberTor(19050)
            tor_type.return_value = tor_instance
            with self.assertRaisesRegex(ValueError, 'No Tor controller'):
                process_onion_service(relay_queues(), BoolTestRun(True))

    def test_remove_hidden_service_handles_absent_and_closed_controller(self) -> None:
        """Skip absent controllers and contain closure during service removal."""
        tor = Tor()
        remove_ephemeral_hidden_service(tor, 'service')
        controller = mock.Mock()
        tor.controller = controller
        remove_ephemeral_hidden_service(tor, 'service')
        controller.remove_ephemeral_hidden_service.assert_called_once_with('service')
        controller.remove_ephemeral_hidden_service.side_effect = stem.SocketClosed()
        remove_ephemeral_hidden_service(tor, 'service')


if __name__ == '__main__':
    unittest.main()
