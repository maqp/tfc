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
import signal
import time

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional as O, TYPE_CHECKING
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from src.backend.relay.process_onion_service import Tor, raise_for_onion_service_control
from src.backend.relay.gui_events import queue_relay_gui_tor_status
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.entities.serialized_command import SerializedCommand
from src.common.statics import RxCommand
from src.common.types_custom import BoolIsOnline, IntPortNumberTor
from src.database.db_local_key import LocalKeyDB
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.gui.local_testing.data_diode_sim import DataDiodeBridge, DataDiodeSimulatorSettings
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.transmitter.main_window.main_menu import HamburgerMenu
from tests.end_to_end.common.e2e_settings import GUI_UPDATE_TIMEOUT_SECONDS
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney
from tests.end_to_end.common.statics import User

if TYPE_CHECKING:
    from src.common.queues import RelayQueue, TxQueue
    from src.database.db_settings import Settings


@contextmanager
def offline_local_key_conditions() -> Iterator[None]:
    """Drop the selected completion command and hold Tor at its startup boundary only on request."""
    connect = Tor.connect

    def queue_without_ready(settings : 'Settings',
                            queues   : 'TxQueue',
                            command  : SerializedCommand,
                            ) -> None:
        """Drop LOCAL_KEY_RDY before encryption while preserving later authenticated commands."""
        if Path('drop_local_key_ready').exists() and command.raw_bytes.startswith(RxCommand.LOCAL_KEY_RDY):
            Path('local_key_ready_dropped').touch()
            return
        queue_command(settings, queues, command)

    def wait_for_bootstrap(tor                  : Tor,
                           queues               : O['RelayQueue']     = None,
                           port_number          : O[IntPortNumberTor] = None,
                           e2e_test_port_number : O[int]              = None,
                           ) -> IntPortNumberTor:
        """Hold the existing loopback Tor startup before a controller or services become available."""
        while Path('hold_tor_bootstrap').exists():
            if queues is not None:
                queue_relay_gui_tor_status(queues, 'Setup   0% - Waiting for Tor bootstrap')
                raise_for_onion_service_control(queues)
            Path('tor_bootstrap_held').touch()
            time.sleep(0.1)
        return connect(tor, queues, port_number, e2e_test_port_number)

    with patch('src.backend.transmitter.commands.security.local_key_setup.queue_command', queue_without_ready), \
         patch.object(Tor, 'connect', wait_for_bootstrap):
        yield


# noinspection PyProtectedMember
class OfflineLocalKeyJourney(PreparedUsersJourney):
    """Replace local keys over real bypassed diode routes while Relay or Tor is unavailable."""

    window: LocalTestMainWindow

    def __init__(self,
                 side        : User,
                 shared      : Path,
                 working     : Path,
                 deadline    : float,
                 router_port : int,
                 ) -> None:
        """Retain the active cable route and Relay processes suspended by this test."""
        super().__init__(side, shared, working, deadline, router_port)
        self.offline_method = ''
        self.paused_relay: list[int] = []
        self.previous_key_hash: O[LKPKHash] = None
        self.replacement_local_key = ''

    def resume_navigation(self) -> None:
        """Retry Relay setup through its normal resend control while the simulated diodes connect."""
        tx   = self.window.transmitter
        page = tx._relay_setup_page
        if (tx._stack.currentWidget() is page and not page._confirmation_code.text()
                and not page._resend_status.text() and page._resend_button.isEnabled()):
            QTest.mouseClick(page._resend_button, Qt.MouseButton.LeftButton)
        super().resume_navigation()

    def monitor_peer_connections(self) -> None:
        """Leave intentionally unavailable Relay and Tor alone until the test restores them."""
        if not self.offline_method:
            super().monitor_peer_connections()

    def run_command(self, command: dict[str, str]) -> None:
        """Expose only the extra local-key fault actions to this dedicated journey."""
        actions = {'begin_offline_key_setup': self.begin_offline_key_setup,
                   'confirm_offline_key': self.confirm_offline_key,
                   'restore_local_key_route': self.restore_local_key_route,
                   'complete_offline_key_with_command': self.complete_offline_key_with_command,
                   'check_offline_key_recovery': self.check_offline_key_recovery}
        if command['action'] not in actions:
            super().run_command(command)
            return
        self.last_command = command['id']
        self.pending_id   = command['id']
        self.stage        = command['action']

        self.expected_method = command.get('method', '')
        actions[command['action']]()

    def identity(self) -> dict[str, str]:
        """Snapshot profile and friendship identities independently of network observations."""
        tx = self.window.transmitter.backend
        rx = self.window.receiver.backend
        if tx is None or rx is None:
            raise AssertionError('Offline local-key setup requires both endpoint backends')
        return {'profiles': ','.join(sorted(profile.profile_pub_key for profile in tx.list_profiles())),
                'contacts': ','.join(sorted(contact.address for contact in tx.list_contacts())),
                'receiver': ','.join(sorted(contact.uid for contact in rx.list_conversations()))}

    def wire_diodes(self, method: str) -> None:
        """Reconnect the existing simulator as one moved adapter, two bridged diodes, or the normal route."""
        panels = {panel._key: panel for panel in self.window._diode_panels}
        if set(panels) != {'source_to_relay', 'relay_to_destination'}:
            raise AssertionError('Offline setup requires both real diode simulators')
        for panel in panels.values():
            for bridge in panel._bridges.values():
                bridge.stop()
            panel._bridges.clear()
        source      = self.window._diode_links['source_to_relay']
        destination = self.window._diode_links['relay_to_destination']
        device      = '/dev/ttyUSB0'
        if method == 'juggling':
            connections = [('source_to_relay', source.address(device, 'input'), destination.address(device, 'output'))]
        elif method == 'bridge':
            connections = [('source_to_relay', source.address(device, 'input'), destination.address(device, 'input')),
                           ('relay_to_destination', destination.address(device, 'input'), destination.address(device, 'output'))]
        else:
            connections = [('source_to_relay', source.address(device, 'input'), source.address(device, 'output')),
                           ('relay_to_destination', destination.address(device, 'input'), destination.address(device, 'output'))]
        for direction, input_address, output_address in connections:
            bridge = DataDiodeBridge(input_address, output_address, DataDiodeSimulatorSettings())
            panel  = panels[direction]

            panel._bridge = bridge
            panel._bridges[device] = bridge
            bridge.start()

    def begin_offline_key_setup(self) -> None:
        """Disconnect Relay or hold Tor bootstrap before starting the password-protected replacement."""
        if self.expected_method not in ('juggling', 'bridge'):
            raise AssertionError('Unknown offline local-key delivery method')
        self.offline_method = self.expected_method
        publish(self.file(self.side, 'offline_identity'), self.identity())
        receiver = self.window.receiver.backend
        relay    = self.window.relay._backend
        if receiver is None or relay is None:
            raise AssertionError('Offline key setup lost an endpoint backend')
        self.previous_key_hash = receiver.local_key_db.lkpk_hash
        Path('drop_local_key_ready').touch()
        if self.offline_method == 'juggling':
            for process in relay.process_list:
                if process.pid is not None:
                    os.kill(process.pid, signal.SIGSTOP)
                    self.paused_relay.append(process.pid)
            self.wire_diodes('juggling')
            self.open_offline_key_page()
        else:
            Path('hold_tor_bootstrap').touch()
            self.press_reconnect('hold Tor before local-key delivery', 1)
            self.wait('Tor bootstrap is held before controller creation',
                      lambda: Path('tor_bootstrap_held').exists(), self.bridge_before_key_setup)

    def bridge_before_key_setup(self) -> None:
        """Bridge both diode directions after Relay reports the real held Tor startup."""
        self.wire_diodes('bridge')
        self.open_offline_key_page()

    def open_offline_key_page(self) -> None:
        """Use the normal New Local Key menu and authentication widgets."""
        page = self.window.transmitter._conversation_page
        QTest.mouseClick(page.main_menu_button, Qt.MouseButton.LeftButton)
        menu = page._main_menu
        if not isinstance(menu, HamburgerMenu):
            raise AssertionError('New Local Key menu was unavailable without Relay readiness')
        QTest.mouseClick(menu.new_local_key_item, Qt.MouseButton.LeftButton)
        self.authenticate_history_action()
        tx = self.window.transmitter
        self.wait('replacement key page without Relay readiness',
                  lambda: tx._stack.currentWidget() is tx._local_key_page, self.send_offline_key)

    def send_offline_key(self) -> None:
        """Send a new local key through the bypassed physical route and reveal its protection key."""
        page = self.window.transmitter._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        QTest.mouseClick(page._resend_button, Qt.MouseButton.LeftButton)
        self.replacement_local_key = ''.join(label.text() for label in page._key_display._chunk_labels)
        rx = self.window.receiver
        self.wait('Receiver receives key ciphertext without Relay',
                  lambda: rx._stack.currentWidget() is rx._local_key_page, self.import_offline_key)

    def import_offline_key(self) -> None:
        """Import the authentic key and prove an old completion cannot dismiss the active setup."""
        rx   = self.window.receiver
        page = rx._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        for index, box in enumerate(page._key_input._boxes):
            QTest.keyClicks(box, self.replacement_local_key[index * 3:(index + 1) * 3])
        backend = rx.backend
        if backend is None or not page._success_panel.isVisible() or backend.local_key_db.lkpk_hash == self.previous_key_hash:
            raise AssertionError('Receiver did not install the bypass-delivered replacement key')
        if self.previous_key_hash is None:
            raise AssertionError('The original key hash was not captured')
        backend.queues.receiver_local_key_setup_done.put(self.previous_key_hash)
        self.check_setup_stays_open()

    def check_setup_stays_open(self) -> None:
        """Observe that Receiver stays on the active key setup while no authenticated Source traffic arrives."""
        until = time.monotonic() + 1.0

        def still_open() -> bool:
            """Require the imported-key confirmation to remain visible after pending events drain."""
            rx = self.window.receiver
            if rx._stack.currentWidget() is not rx._local_key_page or not rx._local_key_page._success_panel.isVisible():
                raise AssertionError('Unauthenticated or stale events dismissed Receiver local-key setup')
            return time.monotonic() >= until

        self.wait('Receiver ignores stale or unauthenticated completion', still_open, self.finish_command)

    def confirm_offline_key(self) -> None:
        """Confirm Source while dropping its ready notice, then inject a real unauthenticated Relay packet."""
        rx   = self.window.receiver
        tx   = self.window.transmitter
        code = rx._local_key_page._confirmation_code.text()
        QTest.mouseClick(tx._local_key_page._confirmation_code, Qt.MouseButton.LeftButton)
        QTest.keyClicks(tx._local_key_page._confirmation_code, code)
        self.wait('Source commits without delivering LOCAL_KEY_RDY',
                  lambda: tx._stack.currentWidget() is tx._conversation_page
                  and Path('local_key_ready_dropped').exists(), self.send_unauthenticated_status)

    def send_unauthenticated_status(self) -> None:
        """Carry a Relay online-status packet through the live bypass without Source authentication."""
        relay = self.window.relay._backend
        tx    = self.window.transmitter.backend
        if relay is None or tx is None:
            raise AssertionError('Relay status probe lost its gateway')
        # Relay's wire timestamp keeps hundredths of a second.
        now       = datetime.now()
        timestamp = now.replace(microsecond=now.microsecond // 10_000 * 10_000)
        packet    = DatagramContactOnlineStatus(OnionPublicKeyContact.from_onion_address(self.peer_address),
                                                BoolIsOnline(False), timestamp,
                                                OnionPublicKeyProfile.from_onion_address(self.own_address))
        original_output = relay.gateway.local_test_output
        original_key    = relay.gateway.buffer_key
        try:
            relay.gateway.local_test_output = self.window._diode_links['source_to_relay']
            relay.gateway.buffer_key = relay.buffer_key
            relay.gateway.write_rxp_datagram(packet)
        finally:
            relay.gateway.local_test_output = original_output
            relay.gateway.buffer_key = original_key
        state = self.window.receiver._conversation_page._conversation_state
        deadline = time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS

        def status_received() -> bool:
            """Require the exact wire event before testing whether setup remains open."""
            observed = state.contact_status_ts_by_uid.get(self.contact_uid())
            if observed == packet.ts and not self.peer_online(self.peer_address):
                return True
            if time.monotonic() >= deadline:
                raise AssertionError(f'Relay status probe was not received: expected={packet.ts}, '
                                     f'observed={observed}')
            return False

        self.wait('Receiver processes unauthenticated Relay status',
                  status_received, self.check_setup_stays_open)

    def restore_local_key_route(self) -> None:
        """Restore both adapter connections and resume the real Relay or Tor startup."""
        self.wire_diodes('normal')
        for pid in self.paused_relay:
            os.kill(pid, signal.SIGCONT)
        self.paused_relay.clear()
        Path('hold_tor_bootstrap').unlink(missing_ok=True)
        self.offline_method = ''
        self.check_setup_stays_open()

    def complete_offline_key_with_command(self) -> None:
        """Select the system log through Source so an authenticated window command completes setup."""
        QTest.mouseClick(self.window.transmitter._conversation_page.system_log_button, Qt.MouseButton.LeftButton)
        rx = self.window.receiver
        self.wait('authenticated Source command dismisses Receiver setup',
                  lambda: rx._stack.currentWidget() is rx._conversation_page, self.finish_command)

    def check_offline_key_recovery(self) -> None:
        """Verify matching persisted replacement keys and unchanged profiles and friendships."""
        receiver = self.window.receiver
        if receiver._stack.currentWidget() is not receiver._conversation_page:
            self.wait('authenticated Source message dismisses Receiver setup',
                      lambda: receiver._stack.currentWidget() is receiver._conversation_page,
                      self.check_offline_key_recovery)
            return
        tx = self.window.transmitter.backend
        rx = self.window.receiver.backend
        if tx is None or rx is None or tx.local_key_db.lkpk_hash != rx.local_key_db.lkpk_hash:
            raise AssertionError('Recovered endpoints have different local keys')
        if rx.local_key_db.lkpk_hash == self.previous_key_hash:
            raise AssertionError('Offline setup retained the old local key')
        if self.identity() != self.required_record(self.side, 'offline_identity'):
            raise AssertionError('Offline local-key setup changed profiles or contact identities')
        for backend in (tx, rx):
            if LocalKeyDB(backend.master_key, backend.settings).lkpk_hash != backend.local_key_db.lkpk_hash:
                raise AssertionError('Offline replacement key was not persisted')
        self.finish_command()
