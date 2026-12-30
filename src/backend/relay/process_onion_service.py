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
import random
import shlex
import shutil
import signal
import socket
import subprocess
import tempfile
import time

from datetime import datetime, timedelta, timezone
from multiprocessing import active_children, Process
from pathlib import Path
from queue import Empty
from typing import Callable, cast, Optional as O, Protocol, TYPE_CHECKING

import stem.connection
import stem.process

from stem.control import Controller

from src.backend.relay.gui_events import (
    onion_service_setup_status,
    queue_relay_gui_profile_status,
    queue_relay_gui_tor_status,
)
from src.backend.relay.local_e2e_tor import LocalE2EController, LocalE2EOnionServiceManager
from src.backend.relay.onion_service_circuits import collect_contact_circuits, collect_onion_service_circuits, replace_socks_auth_identity
from src.backend.relay.onion_service_manager import MultiOnionServiceManager, OnionServiceState
from src.backend.relay.profile_registry import RelayProfileRegistry
from src.backend.relay.profile_runtime import (
    activate_profile_snapshot,
    apply_profile_policy_to_snapshot,
    profile_status_generation,
    queue_profile_client_state,
    reconcile_profile_snapshot,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.profile_policy import ProfileOnlinePolicy
from src.common.exceptions import CriticalError, ValidationError
from src.common.process import platform_is_tails
from src.common.statics import DataDir, MonitorQueueSignal, PortNumber, QueueSignal, RelayLimits
from src.common.types_custom import (
    BoolAllowContactRequests,
    BoolIsPending,
    BoolTestRun,
    IntPortNumberFlask,
    IntPortNumberTor,
    StrTorPathToBinary,
    StrTorPathToControlSocketFile,
)
from src.common.utils.io import get_working_dir
from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus
from src.datagrams.tx_rp.command.block_contact import DatagramBlockContact
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles, RelayProfileSetupRecord


ALWAYS_HIDE_TOR_CIRCUITS = False


if TYPE_CHECKING:
    from src.backend.relay.entities import RelayCircuitHop, RelayContactCircuits, RelayOnionCircuit
    from src.common.queues import RelayQueue
    from src.datagrams.tx_rp.command.profile_online import DatagramRelayBringProfileOnline, DatagramRelayTakeProfileOffline


def tor_circuits_hidden() -> bool:
    """Return whether Relay should skip querying and displaying Tor circuits."""
    return ALWAYS_HIDE_TOR_CIRCUITS or platform_is_tails()


class OnionServiceControl(Exception):
    """Interrupt an in-progress Tor startup with a Relay control command."""

    def __init__(self, command: MonitorQueueSignal) -> None:
        """Store the Relay control command that interrupted startup."""
        super().__init__(command)
        self.command = command


class TorProcess(Protocol):
    """Minimal subprocess interface returned by Stem's Tor launcher."""

    def poll(self) -> O[int]:
        """Return the exit code if the process has exited, otherwise None."""

    def terminate(self) -> None:
        """Request graceful process termination."""

    def wait(self, timeout: O[float] = None) -> object:
        """Wait for process termination."""

    def kill(self) -> None:
        """Force process termination."""


class ProfileTokenSender(Protocol):
    """One-way channel used to deliver profile URL tokens to servers."""

    def send(self, value: tuple[object, object], /) -> None:
        """Send one profile/contact URL-token tuple."""

    def close(self) -> None:
        """Close the one-way token channel."""


def raise_for_onion_service_control(queues: O['RelayQueue']) -> None:
    """Raise when the GUI requested reconnect, exit, or wipe during startup."""
    if queues is None:
        return

    try:
        command = queues.close_onion_service_signal.get_nowait()
    except Empty:
        return
    raise OnionServiceControl(command)


class Tor:
    """Tor class manages the starting and stopping of Tor client."""

    def __init__(self) -> None:
        """Create an empty Tor process and controller runtime."""
        self.tor_process           = None  # type: O[TorProcess]
        self.controller            = None  # type: O[Controller]
        self.tor_data_directory    = None  # type: O[Path]
        self.tor_runtime_directory = None  # type: O[tempfile.TemporaryDirectory[str]]

    def connect(self,
                queues               : O['RelayQueue']     = None,
                port_number          : O[IntPortNumberTor] = None,
                e2e_test_port_number : O[int]              = None,
                ) -> IntPortNumberTor:
        """Launch Tor as a subprocess.

        If TFC is running on top of Tails, do not launch a separate
        instance of Tor.
        """
        if e2e_test_port_number is not None:
            self.controller = cast(Controller, cast(object, LocalE2EController(e2e_test_port_number)))
            if queues is not None:
                queue_relay_gui_tor_status(queues, 'Setup  70% - Local E2E transport is ready')
            return IntPortNumberTor(e2e_test_port_number)

        if port_number is None:
            port_number = self.get_available_port_number()

        if platform_is_tails():
            raise_for_onion_service_control(queues)
            controller = Controller.from_port(port=PortNumber.TOR_CONTROL_PORT)
            controller.authenticate()
            self.controller = controller
            raise_for_onion_service_control(queues)

            return port_number

        path_to_tor                = self.get_tor_path()
        tor_data_directory         = self.get_data_directory()
        tor_runtime_directory      = tempfile.TemporaryDirectory(prefix='tfc-tor-')
        self.tor_data_directory    = tor_data_directory
        self.tor_runtime_directory = tor_runtime_directory

        path_to_control_socket_file = StrTorPathToControlSocketFile(
            os.path.join(tor_runtime_directory.name, 'control_socket'))

        self.launch_tor_process(port_number,
                                path_to_control_socket_file,
                                tor_data_directory,
                                path_to_tor,
                                queues)

        start_ts         = time.monotonic()
        startup_deadline = start_ts + timedelta(minutes=2).total_seconds()

        # Controller reconnects must not extend the bootstrap deadline.
        controller = self.connect_controller(path_to_control_socket_file, queues,
                                             tor_process      = self.tor_process,
                                             startup_deadline = startup_deadline)
        self.controller = controller

        while True:
            raise_for_onion_service_control(queues)
            if self.tor_process is not None and self.tor_process.poll() is not None:
                raise CriticalError('Tor exited before startup completed.')

            now = time.monotonic()
            if now >= startup_deadline:
                raise CriticalError('Tor startup timed out after two minutes.')

            time.sleep(0.1)
            try:
                response = controller.get_info('status/bootstrap-phase')
            except stem.SocketClosed:
                controller = self.connect_controller(path_to_control_socket_file, queues,
                                                     tor_process      = self.tor_process,
                                                     startup_deadline = startup_deadline)
                self.controller = controller
                continue

            summary = next((part[8:] for part in shlex.split(response)
                            if part[:8] == 'SUMMARY='), '')

            if summary == 'Done':
                tor_version = controller.get_version().version_str.split(' (')[0]
                message     = f'Setup  70% - Tor {tor_version} is now running'
                if queues is not None:
                    queue_relay_gui_tor_status(queues, message)
                break

            if now - start_ts > 15:
                start_ts = now
                controller.close()
                controller = self.connect_controller(path_to_control_socket_file, queues,
                                                     tor_process      = self.tor_process,
                                                     startup_deadline = startup_deadline)
                self.controller = controller

        return port_number

    def launch_tor_process(self,
                           port                        : IntPortNumberTor,
                           path_to_control_socket_file : StrTorPathToControlSocketFile,
                           tor_data_directory          : Path,
                           path_to_tor                 : StrTorPathToBinary,
                           queues                      : O['RelayQueue'] = None,
                           ) -> None:
        """Launch Tor without blocking Stem until bootstrap completes."""
        retry_for   = timedelta(minutes=2)
        retry_delay = 0.25
        start_ts    = time.monotonic()

        while True:
            raise_for_onion_service_control(queues)
            try:
                # Tie Tor to the GUI parent. Owning this worker through Stem
                # would also stop Tor during routine controller reconnects.
                self.tor_process = stem.process.launch_tor_with_config(
                    config             = {'DataDirectory'               : os.fspath(tor_data_directory),
                                          'CacheDirectory'              : os.fspath(tor_data_directory),
                                          'DataDirectoryGroupReadable'  : '0',
                                          'CacheDirectoryGroupReadable' : '0',
                                          'SocksPort'                   : str(port),
                                          'ControlSocket'               : path_to_control_socket_file,
                                          'Log'                         : 'notice stdout',
                                          'GeoIPFile'                   : '/usr/share/tor/geoip',
                                          'GeoIPv6File'                 : '/usr/share/tor/geoip6',
                                          '__OwningControllerProcess'   : str(os.getppid())},
                    tor_cmd            = path_to_tor,
                    completion_percent = 0)
                break

            except OSError as exc:
                if time.monotonic() - start_ts > retry_for.total_seconds():
                    raise CriticalError('Failed to launch Tor after repeated retries.') from exc

                time.sleep(retry_delay)
                retry_delay = min(retry_delay * 2, 5.0)

    @staticmethod
    def connect_controller(path_to_control_socket_file : StrTorPathToControlSocketFile,
                           queues                      : O['RelayQueue'] = None,
                           *,
                           tor_process                 : O[TorProcess]   = None,
                           startup_deadline            : O[float]        = None,
                           ) -> Controller:
        """Retry controller setup while Tor is alive and within its startup deadline."""
        if startup_deadline is None:
            startup_deadline = time.monotonic() + timedelta(minutes=2).total_seconds()

        while True:
            raise_for_onion_service_control(queues)
            if tor_process is not None and tor_process.poll() is not None:
                raise CriticalError('Tor exited before startup completed.')
            if time.monotonic() >= startup_deadline:
                raise CriticalError('Tor startup timed out after two minutes.')

            controller: O[Controller] = None
            try:
                connected_controller: Controller = Controller.from_socket_file(path=path_to_control_socket_file)
                controller = connected_controller
                connected_controller.authenticate()
                return connected_controller
            except (OSError, stem.SocketError, stem.connection.AuthenticationFailure):
                if controller is not None:
                    controller.close()
                time.sleep(0.1)

    def stop(self) -> None:
        """Stop the Tor subprocess."""
        if self.controller is not None:
            try:
                self.controller.close()
            except stem.SocketClosed:
                pass
            self.controller = None

        tor_process = self.tor_process
        if tor_process is not None:
            tor_process.terminate()
            try:
                tor_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                tor_process.kill()
                tor_process.wait(timeout=3)
            self.tor_process = None

        tor_runtime_directory = self.tor_runtime_directory
        if tor_runtime_directory is not None:
            tor_runtime_directory.cleanup()
            self.tor_runtime_directory = None

        # Keep Tor's consensus, microdescriptors, and guard state for the next
        # launch. TFC's wipe operation removes the complete working directory.
        self.tor_data_directory = None

    @staticmethod
    def get_data_directory() -> Path:
        """Return TFC's private, persistent Tor state and directory cache."""
        data_directory = Path(get_working_dir()) / DataDir.USER_DATA / DataDir.TOR
        try:
            if data_directory.is_symlink():
                raise CriticalError('Tor data directory must not be a symbolic link.')
            data_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not data_directory.is_dir():
                raise CriticalError('Tor data directory path is not a directory.')
            data_directory.chmod(0o700)
        except OSError as exc:
            raise CriticalError('Could not create Tor data directory.') from exc
        return data_directory

    @staticmethod
    def get_tor_path() -> StrTorPathToBinary:
        """Return the installed Tor executable path or exit."""
        tor_cmd = shutil.which('tor')
        if tor_cmd is None:
            raise CriticalError('Could not find Tor. Is it installed?')
        return StrTorPathToBinary(tor_cmd)

    @staticmethod
    def get_available_port_number() -> IntPortNumberTor:
        """Find a random available port number within the given range."""
        port_number_min = 1000
        port_number_max = 65535

        rng = random.SystemRandom()

        with socket.socket() as temp_sock:
            while True:
                try:
                    temp_sock.bind(('127.0.0.1', rng.randint(port_number_min,
                                                             port_number_max)))
                    break
                except OSError:
                    pass
            _ip_addr, port_number = temp_sock.getsockname()  # type: str, int

        if platform_is_tails():
            from src.common.statics import PortNumber
            return IntPortNumberTor(PortNumber.TOR_SOCKS_PORT)

        return IntPortNumberTor(port_number)

    @staticmethod
    def get_available_local_port() -> IntPortNumberFlask:
        """Return an available local TCP port for the relay's Flask server."""
        with socket.socket() as temp_sock:
            temp_sock.bind(('127.0.0.1', 0))
            return IntPortNumberFlask(temp_sock.getsockname()[1])


def drain_relay_status_messages(queues : 'RelayQueue') -> list[str]:
    """Drain queued Relay status messages for bundled printing."""
    messages = []

    while queues.relay_status_messages.qsize() > 0:
        messages.append(queues.relay_status_messages.get())

    return messages


def apply_profile_online_command(service_manager : MultiOnionServiceManager,
                                 queues          : 'RelayQueue',
                                 command         : 'DatagramRelayBringProfileOnline | DatagramRelayTakeProfileOffline',
                                 registry        : O[RelayProfileRegistry] = None,
                                 policy          : O[ProfileOnlinePolicy]  = None,
                                 ) -> bool:
    """Apply one profile command and report Relay-observed state to Receiver."""
    if registry is not None and policy is not None:
        try:
            policy.set_manual_override(registry.get_by_profile_id(command.profile_pub_key).setup,
                                       command.online,
                                       datetime.now(timezone.utc))
        except ValidationError:
            return False
    return set_profile_online_state(service_manager,
                                    queues,
                                    command.profile_pub_key,
                                    command.online,
                                    registry)


def set_profile_online_state(service_manager : MultiOnionServiceManager,
                             queues          : 'RelayQueue',
                             profile_pub_key : OnionPublicKeyProfile,
                             online          : bool,
                             registry        : O[RelayProfileRegistry] = None,
                             ) -> bool:
    """Set the requested profile state and report it, even when it stays the same."""
    onion_address = profile_pub_key.onion_address
    try:
        previous_status = service_manager.status(onion_address)
        status = (service_manager.bring_online(onion_address)
                  if online
                  else service_manager.take_offline(onion_address))
    except stem.ControllerError as exc:
        queue_relay_gui_tor_status(queues, f'Profile U:{onion_address[:5]} state change failed: {exc}')
        return False
    except ValidationError:
        return False

    generation = status.generation
    if registry is not None:
        try:
            record     = registry.get_by_profile_id(profile_pub_key)
            generation = profile_status_generation(record, generation)
        except ValidationError:
            return False
        if previous_status.state != status.state:
            queue_profile_client_state(queues, record, online=online)
    queues.from_onion_to_rxp_profile_statuses.put(
        DatagramProfileOnlineStatus(profile_pub_key,
                                    online,
                                    generation,
                                    timestamp=datetime.now()))
    state   = 'online' if online else 'offline'
    message = f"Profile U:{onion_address[:5]} is now {state}."
    queue_relay_gui_profile_status(queues,
                                   onion_address,
                                   online,
                                   message)
    queue_relay_gui_tor_status(
        queues,
        message)
    return True


def drain_profile_contact_updates(service_manager : MultiOnionServiceManager,
                                  registry        : RelayProfileRegistry,
                                  queues          : 'RelayQueue',
                                  ) -> int:
    """Apply profile-specific contact updates to the Relay registry and its clients."""
    applied = 0
    queue   = queues.from_txp_to_onion_profile_contact_updates

    while True:
        try:
            added, pending, datagram = queue.get_nowait()
        except Empty:
            break

        profile_pub_key = datagram.profile_pub_key
        try:
            if isinstance(datagram, DatagramBlockContact):
                registry.set_contact_blocked(profile_pub_key, datagram.onion_pub_key, blocked=datagram.is_blocked)
                record = registry.get_by_profile_id(profile_pub_key)
                if datagram.is_blocked:
                    queues.from_cli_to_onion_url_tokens.put((profile_pub_key, datagram.onion_pub_key, None))
                else:
                    # Send unblock and restart from one producer so IPC preserves their order.
                    queues.from_rec_to_sch_client_contact_mgmt_commands.put(datagram)
                if (not datagram.is_blocked
                        and service_manager.status(profile_pub_key.onion_address).state == OnionServiceState.ONLINE):
                    queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                        (QueueSignal.RP_ADD_CONTACT_HEADER,
                         [datagram.onion_pub_key],
                         BoolIsPending(datagram.onion_pub_key in record.pending_contacts),
                         None,
                         profile_pub_key,
                         record.buffer_key, False))
            elif added:
                if not isinstance(datagram, DatagramRelayAddContact):
                    continue
                record = registry.get_by_profile_id(profile_pub_key)
                registry.add_contact(profile_pub_key, datagram.onion_pub_key, pending=bool(pending))
                if service_manager.status(profile_pub_key.onion_address).state == OnionServiceState.ONLINE:
                    queues.from_rec_to_sch_client_contact_mgmt_commands.put(
                        (QueueSignal.RP_ADD_CONTACT_HEADER,
                         [datagram.onion_pub_key],
                         BoolIsPending(bool(pending)),
                         datagram.use_user_pubkey_and_contact_ct if pending else None,
                         profile_pub_key,
                         record.buffer_key, False))
            else:
                registry.remove_contact(profile_pub_key, datagram.onion_pub_key)
        except ValidationError:
            continue
        applied += 1

    return applied


def drain_profile_online_commands(service_manager : MultiOnionServiceManager,
                                  queues          : 'RelayQueue',
                                  registry        : O[RelayProfileRegistry] = None,
                                  policy          : O[ProfileOnlinePolicy]  = None,
                                  ) -> int:
    """Apply all queued online and offline commands in arrival order."""
    applied = 0
    queue   = queues.from_txp_to_onion_profile_online_commands
    while True:
        try:
            command = queue.get_nowait()
        except Empty:
            return applied
        if apply_profile_online_command(service_manager, queues, command, registry, policy):
            applied += 1


def apply_scheduled_profile_policy(service_manager : MultiOnionServiceManager,
                                   registry        : RelayProfileRegistry,
                                   queues          : 'RelayQueue',
                                   policy          : ProfileOnlinePolicy,
                                   timestamp       : O[datetime] = None,
                                   ) -> int:
    """Apply changed policy states and leave failed transitions eligible for retry."""
    now       = timestamp or datetime.now(timezone.utc)
    decisions = policy.evaluate(tuple(record.setup for record in registry.records()), now)

    applied = 0
    for decision in decisions:
        if set_profile_online_state(service_manager, queues, decision.profile_pub_key, decision.online, registry):
            applied += 1
        else:
            policy.retry_transition(decision.profile_pub_key)
    return applied


def _launch_test_profile_snapshot() -> DatagramRelaySetupProfiles:
    """Mock two online Source profiles, each waiting to add the other."""
    first_key  = OnionServicePrivateKey()
    second_key = OnionServicePrivateKey()
    buffer_key = BufferKey()
    code       = ConfirmationCode(b'\x00')

    profiles = tuple(
        RelayProfileSetupRecord(onion_private_key = own_key,
                                buffer_key        = buffer_key,
                                confirmation_code = code,
                                desired_online    = True,
                                pending_contacts  = (OnionPublicKeyContact.from_onion_address(peer_key.onion_addr),))
        for own_key, peer_key in ((first_key, second_key), (second_key, first_key))
    )
    return DatagramRelaySetupProfiles(profiles=profiles, allow_contact_requests=BoolAllowContactRequests(True))


def process_onion_service(queues               : 'RelayQueue',
                          test_run             : BoolTestRun,
                          e2e_test_port_number : O[int] = None,
                          ) -> None:
    """Manage the Tor Onion Service and control Tor via stem."""
    tor                   : O[Tor]                        = None
    service_manager       : O[MultiOnionServiceManager]   = None
    server_processes      : dict[str, Process]            = {}
    profile_token_senders : dict[str, ProfileTokenSender] = {}
    registry              : O[RelayProfileRegistry]       = None

    profile_policy = ProfileOnlinePolicy()

    def policy_now() -> O[datetime]:
        """Use a controlled clock only for the opt-in loopback E2E transport."""
        clock_path = os.environ.get('TFC_E2E_POLICY_CLOCK') if e2e_test_port_number is not None else None
        if clock_path and os.path.isfile(clock_path):
            return datetime.fromisoformat(Path(clock_path).read_text(encoding='ascii'))
        return None

    def stop_profile_servers() -> None:
        """Stop endpoint servers and close their URL-token channels."""
        # A SIGTERM can arrive while activation is still starting servers,
        # before their handles have been added to server_processes.
        processes = tuple(dict.fromkeys((*server_processes.values(), *active_children())))
        for process in processes:
            if process.is_alive():
                process.terminate()
        for process in processes:
            process.join(timeout=1.0)
        for sender in profile_token_senders.values():
            sender.close()
        profile_token_senders.clear()

    def services_to_launch() -> int:
        """Return the number of Onion Services targeted for publication."""
        if service_manager is not None:
            return sum(status.state != OnionServiceState.OFFLINE
                       for status in service_manager.statuses())
        return sum(profile.desired_online for profile in profile_snapshot.profiles)

    def stop_tor_on_signal(_signum: int, _frame: object) -> None:
        """Stop Tor and children without raising through Python's exit hooks."""
        # Relay shutdown may send SIGTERM again while this handler is still
        # reaping profile servers. Ignore repeats so cleanup is not interrupted.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            # Reap servers before controller calls that could block shutdown.
            stop_profile_servers()
        finally:
            try:
                if service_manager is not None:
                    service_manager.shutdown()
            finally:
                try:
                    if tor is not None:
                        tor.stop()
                finally:
                    # SystemExit raised from a signal handler can interrupt
                    # multiprocessing's atexit joins and print a traceback.
                    os._exit(0)

    signal.signal(signal.SIGTERM, stop_tor_on_signal)

    message = 'Setup   0% - Waiting for Onion Service configuration...'
    queue_relay_gui_tor_status(queues, message)

    drain_relay_status_messages(queues)

    profile_queue = queues.from_rec_to_onion_service_process_profile_setup_data

    if test_run:
        incoming_snapshot = _launch_test_profile_snapshot()
    else:
        while profile_queue.qsize() == 0:
            drain_relay_status_messages(queues)
            time.sleep(0.1)
        incoming_snapshot = profile_queue.get()

    profile_snapshot = apply_profile_policy_to_snapshot(incoming_snapshot,
                                                        profile_policy,
                                                        login     = True,
                                                        timestamp = policy_now())
    if not profile_snapshot.profiles:
        raise CriticalError('Relay profile setup contained no profiles.')

    tor_port = Tor.get_available_port_number()
    reconnect_attempt = False

    while True:
        try:
            drain_relay_status_messages(queues)
            message = ('Setup  10% - Launching Tor...' if not reconnect_attempt
                       else 'Setup  10% - Reconnecting Tor...')
            queue_relay_gui_tor_status(queues, message)
            tor_instance = Tor()
            tor = tor_instance
            tor_port = (tor_instance.connect(queues, tor_port)
                        if e2e_test_port_number is None else
                        tor_instance.connect(queues, tor_port, e2e_test_port_number))
        except OnionServiceControl as control:
            if tor is not None:
                tor.stop()
            if control.command == MonitorQueueSignal.RECONNECT:
                reconnect_attempt = True
                continue
            queues.to_process_monitor.put(control.command)
            time.sleep(5)
            return
        except (EOFError, KeyboardInterrupt):
            return
        except (CriticalError, SystemExit):
            stop_profile_servers()
            if tor is not None:
                tor.stop()
            raise

        assert tor is not None
        controller = tor.controller
        if controller is None:
            raise CriticalError('No Tor controller')
        try:
            drain_relay_status_messages(queues)
            message = onion_service_setup_status(75, services_to_launch())
            queue_relay_gui_tor_status(queues, message)

            if service_manager is None:
                service_manager = (LocalE2EOnionServiceManager(controller)
                                   if e2e_test_port_number is not None
                                   else MultiOnionServiceManager(controller))
                registry = RelayProfileRegistry(Tor.get_available_local_port)
                assert registry is not None
                assert service_manager is not None
                started_processes = activate_profile_snapshot(profile_snapshot,
                                                              registry,
                                                              service_manager,
                                                              queues,
                                                              tor_port,
                                                              profile_token_senders = profile_token_senders,
                                                              test_run              = test_run)
                server_processes.update((record.onion_address, process)
                                        for record, process in zip(registry.records(), started_processes))
                for record in registry.records():
                    queues.from_rec_to_diff_comp_public_keys.put(record.profile_pub_key)
            else:
                assert registry is not None
                for profile_status in service_manager.reconnect(controller):
                    status_generation = profile_status_generation(
                        registry.get(profile_status.onion_address), profile_status.generation)
                    queues.from_onion_to_rxp_profile_statuses.put(
                        DatagramProfileOnlineStatus(OnionPublicKeyProfile.from_onion_address(profile_status.onion_address),
                                                    True,
                                                    status_generation,
                                                    timestamp=datetime.now()))
                    message = f'Profile U:{profile_status.onion_address[:5]} is online after reconnect.'
                    queue_relay_gui_profile_status(queues,
                                                   profile_status.onion_address,
                                                   True,
                                                   message)

            message = onion_service_setup_status(100, services_to_launch())
            queue_relay_gui_tor_status(queues, message)
            drain_relay_status_messages(queues)

        except (KeyboardInterrupt, stem.SocketClosed):
            tor.stop()
            return

        command = monitor_queues(tor,
                                 service_manager,
                                 queues,
                                 registry,
                                 tor_port,
                                 server_processes,
                                 profile_token_senders,
                                 profile_policy,
                                 policy_now)
        if command == MonitorQueueSignal.RECONNECT:
            reconnect_attempt = True
            continue
        stop_profile_servers()
        return


def remove_ephemeral_hidden_service(tor        : Tor,
                                    service_id : str
                                    ) -> None:
    """Remove an active Onion Service if the controller connection is available."""
    if tor.controller is None:
        return

    try:
        tor.controller.remove_ephemeral_hidden_service(service_id)
    except stem.SocketClosed:
        pass


def monitor_queues(tor                   : Tor,
                   service_manager       : MultiOnionServiceManager,
                   queues                : 'RelayQueue',
                   registry              : O[RelayProfileRegistry]          = None,
                   tor_port              : O[IntPortNumberTor]              = None,
                   server_processes      : O[dict[str, Process]]            = None,
                   profile_token_senders : O[dict[str, ProfileTokenSender]] = None,
                   profile_policy        : O[ProfileOnlinePolicy]           = None,
                   policy_clock          : O[Callable[[], O[datetime]]]     = None,
                   ) -> O[MonitorQueueSignal]:
    """Monitor queues for incoming packets."""
    circuits_hidden = tor_circuits_hidden()

    profile_queue          = queues.from_rec_to_onion_service_process_profile_setup_data
    profile_token_queue    = queues.from_cli_to_onion_url_tokens
    circuit_gui_queue      = queues.relay_gui_onion_circuits
    socks_auth_queue       = queues.from_sch_to_onion_socks_auth
    contact_activity_queue = queues.from_srv_to_onion_contact_activity
    last_circuit_poll      = 0.0
    last_circuit_snapshot  = None

    circuit_relay_cache      : dict[str, 'RelayCircuitHop'] = {}
    socks_auth_identities    : dict[str, tuple[str, str]]   = {}
    incoming_identities      : dict[str, tuple[str, str]]   = {}
    pending_contact_activity : dict[tuple[str, str], None]  = {}

    while True:
        try:
            time.sleep(0.1)

            # Keep draining circuit events when hidden so the producers can keep running.
            while True:
                try:
                    username, profile_address, contact_address = socks_auth_queue.get_nowait()
                except Empty:
                    break
                if not circuits_hidden:
                    replace_socks_auth_identity(socks_auth_identities,
                                                str(username),
                                                str(profile_address),
                                                str(contact_address))

            # Bound each drain even if HTTP workers keep refilling the queue.
            # Preserve attribution order while coalescing repeated contact activity.
            for _ in range(RelayLimits.CIRCUIT_ACTIVITY_QUEUE_SIZE):
                try:
                    profile_address, contact_address = contact_activity_queue.get_nowait()
                except Empty:
                    break
                if not circuits_hidden:
                    pending_contact_activity[(str(profile_address), str(contact_address))] = None

            if registry is not None:
                drain_profile_contact_updates(service_manager, registry, queues)
            drain_profile_online_commands(service_manager, queues, registry, profile_policy)
            if registry is not None and profile_policy is not None:
                controlled_now = policy_clock() if policy_clock else None
                apply_scheduled_profile_policy(service_manager, registry, queues, profile_policy,
                                               **({'timestamp': controlled_now} if controlled_now else {}))

            now = time.monotonic()
            if not circuits_hidden and (now - last_circuit_poll >= 1.0 or pending_contact_activity):
                last_circuit_poll = now
                controller = tor.controller
                assert controller is not None

                snapshot: tuple['RelayContactCircuits', ...] | tuple['RelayOnionCircuit', ...]
                if registry is None and socks_auth_identities:
                    snapshot = collect_contact_circuits(
                        controller,
                        tuple(dict.fromkeys(socks_auth_identities.values())),
                        socks_auth_identities,
                        incoming_identities,
                        tuple(pending_contact_activity),
                        circuit_relay_cache)
                    pending_contact_activity.clear()
                elif registry is None:
                    snapshot = collect_onion_service_circuits(
                        controller,
                        tuple(status.onion_address for status in service_manager.statuses()
                              if status.state == OnionServiceState.ONLINE),
                        circuit_relay_cache)
                    pending_contact_activity.clear()
                else:
                    snapshot = collect_contact_circuits(
                        controller,
                        tuple((profile_pub_key.onion_address, contact_pub_key.onion_address)
                              for profile_pub_key, contact_pub_key in registry.client_routes()),
                        socks_auth_identities,
                        incoming_identities,
                        tuple(pending_contact_activity),
                        circuit_relay_cache)
                    pending_contact_activity.clear()
                if snapshot != last_circuit_snapshot:
                    circuit_gui_queue.put(snapshot)
                    last_circuit_snapshot = snapshot

            while (profile_token_senders is not None
                   and profile_token_queue.qsize() > 0):
                profile_pub_key, contact, url_token = profile_token_queue.get()
                if registry is not None:
                    try:
                        record = registry.get_by_profile_id(profile_pub_key)
                    except ValidationError:
                        continue
                    if contact in record.blocked_contacts:
                        url_token = None
                sender = profile_token_senders.get(profile_pub_key.onion_address)
                if sender is not None:
                    try:
                        sender.send((contact, url_token))
                    except (BrokenPipeError, EOFError, OSError):
                        pass

            while (profile_queue.qsize() > 0
                   and registry is not None
                   and tor_port is not None
                   and server_processes is not None):
                refreshed_snapshot = profile_queue.get()
                try:
                    refresh_now = policy_clock() if policy_clock else None
                    effective_snapshot = (apply_profile_policy_to_snapshot(refreshed_snapshot,
                                                                           profile_policy,
                                                                           timestamp=refresh_now)
                                          if profile_policy is not None else refreshed_snapshot)
                    reconcile_profile_snapshot(effective_snapshot,
                                               registry,
                                               service_manager,
                                               queues,
                                               tor_port,
                                               server_processes,
                                               profile_token_senders=profile_token_senders)
                    queue_relay_gui_tor_status(queues, 'Relay profile configuration updated.')
                except Exception as exc:
                    queue_relay_gui_tor_status(queues, f'Relay profile update failed: {exc}')

            drain_relay_status_messages(queues)

            if queues.close_onion_service_signal.qsize() > 0:
                command = queues.close_onion_service_signal.get()
                if command != MonitorQueueSignal.RECONNECT:
                    service_manager.shutdown()
                else:
                    for status in service_manager.prepare_reconnect():
                        status_generation = status.generation
                        if registry is not None:
                            status_generation = profile_status_generation(
                                registry.get(status.onion_address), status.generation)
                        queues.from_onion_to_rxp_profile_statuses.put(
                            DatagramProfileOnlineStatus(OnionPublicKeyProfile.from_onion_address(status.onion_address),
                                                        False,
                                                        status_generation,
                                                        timestamp=datetime.now()))
                tor.stop()
                if command == MonitorQueueSignal.RECONNECT:
                    return command
                queues.to_process_monitor.put(command)
                time.sleep(5)
                return command

        except (EOFError, KeyboardInterrupt):
            pass
        except stem.SocketClosed:
            service_manager.shutdown()
            tor.stop()
            return None
