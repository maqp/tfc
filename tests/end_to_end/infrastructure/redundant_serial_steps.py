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

import hashlib
import time

from contextlib import ExitStack
from functools import partial
from pathlib import Path
from threading import Lock
from typing import Optional as O, TYPE_CHECKING
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from src.common.gateway.gateway import Gateway
from src.common.gateway.serial_receive import decode_and_validate_serial_copy
from src.common.statics import DataDir, DatagramHeader, FieldLength
from src.gui.local_testing.data_diode_sim import DataDiodeSimulatorSettings
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from tests.end_to_end.common.e2e_settings import DELIVERY_TIMEOUT_SECONDS
from tests.end_to_end.common.statics import User
from tests.end_to_end.infrastructure.packet_range_steps import exercise_packet_range
from tests.end_to_end.infrastructure.serial_notification_steps import (
    check_notification_settings,
    exercise_input_notifications,
    exercise_live_input_removal,
    exercise_output_notifications,
)
from tests.end_to_end.infrastructure.simulator_steps import (
    exercise_selected_faults,
    check_simulator_settings_after_diode_changes,
    record_simulator_copy,
)
from tests.end_to_end.settings.data_diode_steps import (
    DataDiodeJourney,
    add_interface,
    click_button,
    close_diode_page,
    open_diode_page,
    remove_interface,
    wait_for_diode,
)


if TYPE_CHECKING:
    from src.gui.local_testing.data_diode_sim import DataDiodeBridge, SocketConnection


class SerialLaneFault:
    """Change real wire bytes deterministically and retain proof of the exercised corruption."""

    def __init__(self,
                 gateway : Gateway,
                 mode    : str,
                 lane    : int,
                 ) -> None:
        """Bind one lane's corruption pattern and its decoder precondition checks."""
        self.gateway    = gateway
        self.mode       = mode
        self.lane       = lane
        self.correction = int(gateway.settings.session_serial_error_correction)
        self.lock       = Lock()

        self.seen: dict[bytes, int] = {}

        self.changed            = 0
        self.dropped            = 0
        self.unexpected_valid   = 0
        self.incorrect_recovery = 0
        self.last_changed_at    = 0.0

    def prepare_packet(self, packet: bytes) -> tuple[str, bytes, bool]:
        """Alter payload bytes without changing the packet-number hints used to match automatic repeats."""
        # Short status frames do not span the disjoint ranges used for user payloads.
        if len(packet) < 100:
            return 'Data flow', packet, False
        identity = hashlib.sha256(packet).digest()
        with self.lock:
            count = self.seen.get(identity, 0)
            self.seen[identity] = count + 1
            if self.mode == 'drop':
                self.dropped += 1
                return 'Dropped', packet, False
            if self.mode == 'clean':
                return 'Data flow', packet, False
            if self.mode == 'independent':
                position = self.lane
            elif self.mode == 'repeats':
                position = count % 3
            else:
                position = 0
            # Preserve number hints and exceed the tested five-byte RS repair limit
            # with disjoint error ranges inside the first codeword.
            start   = 32 + position * 24
            length  = self.correction if self.mode == 'correctable' else 12
            damaged = bytearray(packet)
            for index in range(start, start + length):
                damaged[index] ^= 0xff
            if self.mode == 'tie':
                del damaged[-self.lane - 1:]
            wire = bytes(damaged)
            self.changed += 1
            self.last_changed_at = time.monotonic()
            decoded = decode_and_validate_serial_copy(self.gateway, wire)
            if self.mode == 'correctable':
                if decoded != decode_and_validate_serial_copy(self.gateway, packet):
                    self.incorrect_recovery += 1
            elif decoded is not None:
                self.unexpected_valid += 1
            return 'Malformed', wire, False


# noinspection PyProtectedMember
class RedundantSerialJourney(DataDiodeJourney):
    """Exercise actual reconstruction across independently corrupted local diode sockets."""

    def __init__(self,
                 side        : User,
                 shared      : Path,
                 working     : Path,
                 deadline    : float,
                 router_port : int,
                 ) -> None:
        """Retain only wire-fault patches and the plaintext baseline needed across test actions."""
        super().__init__(side, shared, working, deadline, router_port)
        self.fault_patches = ExitStack()
        self.lane_faults: list[SerialLaneFault] = []
        self.before_rows: tuple[MessageDisplay, ...] = ()
        self.before_files: set[Path] = set()
        self.before_nickname = ''
        self.closed_connections: list[tuple[DataDiodeBridge, SocketConnection]] = []

    def run_command(self, command: dict[str, str]) -> None:
        """Expose bounded transport actions while retaining the normal message, command, and file workflows."""
        actions = {'prepare_serial_lanes', 'set_serial_faults', 'check_serial_faults', 'clear_serial_faults',
                   'queue_serial_messages', 'check_serial_messages', 'capture_serial_plaintext',
                   'queue_unrecoverable_message', 'queue_unrecoverable_command', 'check_no_corrupt_plaintext',
                   'reconnect_serial_lane', 'check_serial_notifications', 'exercise_simulator', 'exercise_packet_range',
                   'check_automatic_replay_settings', 'send_with_first_receiver_copy_dropped'}
        if command['action'] not in actions:
            super().run_command(command)
            return
        self.last_command = command['id']
        self.pending_id   = command['id']

        action = command['action']
        if action == 'prepare_serial_lanes':
            self.prepare_serial_lanes(int(command['correction']), int(command['lanes']))
        elif action == 'set_serial_faults':
            self.set_serial_faults(command['method'])
        elif action == 'check_serial_faults':
            self.check_serial_faults(command['method'])
        elif action == 'clear_serial_faults':
            self.fault_patches.close()
            self.lane_faults.clear()
        elif action == 'queue_serial_messages':
            self.queue_serial_messages(command['text'])
        elif action == 'check_serial_messages':
            self.check_serial_messages(command['text'])
            return
        elif action == 'capture_serial_plaintext':
            self.before_rows     = self.plaintext_rows()
            self.before_files    = set(Path(DataDir.RECEIVED_FILES).rglob('*'))
            previous_state       = self.window.receiver._conversation_page._conversation_state
            self.before_nickname = previous_state.conversations_by_uid[self.contact_uid()].name
        elif action == 'queue_unrecoverable_message':
            self.queue_message(command['text'])
        elif action == 'queue_unrecoverable_command':
            self.queue_unrecoverable_command(command['text'])
            return
        elif action == 'check_no_corrupt_plaintext':
            until = time.monotonic() + 1

            def unchanged() -> bool:
                """Reject every new plaintext or file row while unrecoverable wire data is being rejected."""
                state = self.window.receiver._conversation_page._conversation_state
                if state.conversations_by_uid[self.contact_uid()].name != self.before_nickname:
                    raise AssertionError('Receiver executed a command from an unvalidated serial packet')
                if self.plaintext_rows() != self.before_rows:
                    raise AssertionError('Unrecoverable or tied serial copies published plaintext or a file row')
                if set(Path(DataDir.RECEIVED_FILES).rglob('*')) != self.before_files:
                    raise AssertionError('Unrecoverable serial copies published a partial received file')
                last_change = 0.0
                for fault in self.lane_faults:
                    with fault.lock:
                        last_change = max(last_change, fault.last_changed_at)
                return time.monotonic() >= until and time.monotonic() - last_change >= 1

            self.wait('no plaintext from unrecoverable serial corruption', unchanged, self.finish_command)
            return
        elif action == 'reconnect_serial_lane':
            self.reconnect_serial_lane()
        elif action == 'check_automatic_replay_settings':
            self.check_automatic_replay_settings()
        elif action == 'send_with_first_receiver_copy_dropped':
            self.send_with_first_receiver_copy_dropped(command['text'])
        elif action == 'exercise_packet_range':
            exercise_packet_range(self, command['method'])
        elif action == 'exercise_simulator':
            if command['method'] in ('manual', 'rates'):
                exercise_selected_faults(self, manual=command['method'] == 'manual')
            elif command['method'] == 'settings_persistence':
                check_simulator_settings_after_diode_changes(self)
            elif command['method'] == 'restart':
                for panel in self.window._diode_panels:
                    if panel._fault_settings != {'/dev/ttyUSB0': DataDiodeSimulatorSettings()}:
                        raise AssertionError('Restart retained session-only simulator faults')
            else:
                raise AssertionError('Unknown selected-diode simulator scenario')
        elif action == 'check_serial_notifications':
            if command['method'] == 'settings':
                check_notification_settings(self.window)
            elif command['method'] == 'restart-settings':
                check_notification_settings(self.window, relay_restart=True)
            elif command['method'] == 'input':
                exercise_input_notifications(self)
            elif command['method'] == 'output':
                exercise_output_notifications(self, unplug_open_port=True)
            elif command['method'] == 'remove-input':
                exercise_live_input_removal(self)
            elif command['method'] == 'disconnected-output':
                exercise_output_notifications(self, unplug_open_port=False)
            else:
                raise AssertionError('Unknown serial notification scenario')
        self.finish_command()

    def prepare_serial_lanes(self,
                             correction : int,
                             lanes      : int,
                             ) -> None:
        """Require shared session settings, then apply the requested real socket lanes through each output's GUI."""
        settings = []
        for shell in (self.window.transmitter, self.window.relay, self.window.receiver):
            backend = shell.backend
            if backend is None:
                raise AssertionError('Serial delivery needs all three running endpoint backends')
            settings.append(backend.gateway.settings)
        if ({int(entry.session_serial_error_correction) for entry in settings} != {correction}
                or len({int(entry.session_serial_baudrate) for entry in settings}) != 1):
            raise AssertionError('The three programs did not load matching global serial settings')
        for shell in (self.window.transmitter, self.window.relay):
            page = open_diode_page(shell)
            while len(page._interface_cards) > lanes:
                remove_interface(page, page._interface_cards[-1], cancel=False)
            while len(page._interface_cards) < lanes:
                add_interface(page)
            for index, card in enumerate(page._interface_cards):
                QTest.keyClick(card._name, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
                QTest.keyClicks(card._name, f'Redundant diode {index + 1}')
                if not card._enabled.isChecked():
                    QTest.mouseClick(card._enabled, Qt.MouseButton.LeftButton)
            click_button(page, 'Save')
            close_diode_page(shell)
        for panel in self.window._diode_panels:
            wait_for_diode('all configured parallel bridges', lambda: len(panel._bridges) == lanes)

    def check_automatic_replay_settings(self) -> None:
        """Check the Settings labels for the supported replay count and the removed idle toggle."""
        dialog = self.window.transmitter._conversation_page._settings_dialog
        if dialog is None or not dialog.isVisible():
            raise AssertionError('Settings must be open to check the automatic replay options')
        labels = {label.text().removesuffix(' *') for label in dialog.findChildren(QLabel) if label.isVisible()}
        if 'Automatic replay count' not in labels or 'Idle automatic replay' in labels:
            raise AssertionError('Settings should offer Automatic replay count without Idle automatic replay')

    def send_with_first_receiver_copy_dropped(self, text: str) -> None:
        """Drop only the first Receiver-bound chat copy and observe both links through the following idle period."""
        relay    = self.window.relay.backend
        receiver = self.window.receiver.backend
        if relay is None or receiver is None:
            raise AssertionError('Packet recovery requires running Relay and Receiver backends')

        bridges: dict[str, DataDiodeBridge] = {panel._key: next(iter(panel._bridges.values()))
                                               for panel in self.window._diode_panels}
        source_link         = bridges['source_to_relay']
        destination_link    = bridges['relay_to_destination']
        prepare_destination = destination_link._prepare_packet

        source_copies: list[tuple[bytes, str, bytes, bool]] = []
        destination_copies: list[tuple[bytes, str, bytes, bool]] = []
        dropped_copy: O[bytes] = None

        def drop_first_chat_copy(wire_copy: bytes) -> tuple[str, bytes, bool]:
            """Pass background traffic and discard only the first chat frame."""
            nonlocal dropped_copy
            if dropped_copy is None:
                decoded_copy = decode_and_validate_serial_copy(receiver.gateway, wire_copy)
                if decoded_copy is not None and decoded_copy[FieldLength.ENCODED_INTEGER:].startswith(DatagramHeader.MESSAGE):
                    dropped_copy = wire_copy
                    return 'Dropped', wire_copy, False
            return prepare_destination(wire_copy)

        with (patch.object(source_link, '_prepare_packet',
                           side_effect=partial(record_simulator_copy, source_link._prepare_packet, source_copies)),
              patch.object(destination_link, '_prepare_packet',
                           side_effect=partial(record_simulator_copy, drop_first_chat_copy, destination_copies))):
            self.queue_message(text)
            wait_for_diode('three copies of the same message on Relay to Receiver',
                           lambda: sum(copy == dropped_copy for copy, _, _, _ in destination_copies) >= 3)
            wait_for_diode('the message to appear in Receiver after its first copy was dropped',
                           lambda: any(row.content == text and row.is_from_user for row in self.plaintext_rows()))
            # Observe both links after delivery, with no further action from the sender.
            QTest.qWait(1500)
            for gateway, copies, expected in (
                    (relay.gateway, source_copies, ['Data flow', 'Data flow', 'Data flow']),
                    (receiver.gateway, destination_copies, ['Dropped', 'Data flow', 'Data flow'])):
                chat_copies = []
                for packet, action, _wire, _manual in copies:
                    decoded = decode_and_validate_serial_copy(gateway, packet)
                    if decoded is not None and decoded[FieldLength.ENCODED_INTEGER:].startswith(DatagramHeader.MESSAGE):
                        chat_copies.append((packet, action))
                actions       = [action for _, action in chat_copies]
                unique_copies = {packet for packet, _ in chat_copies}
                if actions != expected or len(unique_copies) != 1:
                    raise AssertionError(f'Expected {expected} into {gateway.settings.program_id}, got {actions} '
                                         f'with {len(unique_copies)} distinct chat frames')
            if sum(row.content == text and row.is_from_user for row in self.plaintext_rows()) != 1:
                raise AssertionError('Receiver displayed a duplicate of the recovered message')

    def set_serial_faults(self, scenario: str) -> None:
        """Patch only simulator wire mutation; retain actual senders, codecs, receive grouping, and delivery."""
        self.fault_patches.close()
        self.lane_faults.clear()
        for panel in self.window._diode_panels:
            backend = self.window.relay.backend if panel._key == 'source_to_relay' else self.window.receiver.backend
            if backend is None:
                raise AssertionError('Fault injection lost its receiving program')
            gateway = backend.gateway
            bridges: list[DataDiodeBridge] = list(panel._bridges.values())
            for lane, bridge in enumerate(bridges):
                if scenario in ('common', 'tie') and panel._key == 'source_to_relay':
                    mode = 'clean'  # Deliver the real ciphertext to Relay before damaging its Receiver-bound copies.
                elif scenario == 'notification':
                    mode = 'drop' if lane == 0 else 'clean'
                elif scenario == 'one-good':
                    mode = ('common', 'drop', 'clean')[lane]
                elif scenario == 'correctable':
                    mode = 'correctable' if lane == 0 else 'drop'
                elif scenario in ('independent', 'repeats', 'common', 'tie'):
                    mode = scenario
                else:
                    raise AssertionError('Unknown serial corruption scenario')
                fault = SerialLaneFault(gateway, mode, lane)
                self.lane_faults.append(fault)
                self.fault_patches.enter_context(patch.object(bridge, '_prepare_packet', side_effect=fault.prepare_packet))

    def check_serial_faults(self, scenario: str) -> None:
        """Require real faulted wire traffic and prove individual copies could not bypass voting or replay recovery."""
        if not self.lane_faults:
            raise AssertionError('No serial lane faults were installed')
        if not any(fault.changed or fault.dropped for fault in self.lane_faults):
            raise AssertionError('The wire corruption scenario did not affect any real packet')
        for fault in self.lane_faults:
            with fault.lock:
                if not fault.seen:
                    if scenario in ('common', 'tie'):
                        continue  # Idle or rejected routes need not exercise every clean lane.
                    raise AssertionError('A configured serial lane never carried a real packet')
                if fault.unexpected_valid or fault.incorrect_recovery:
                    raise AssertionError('The corruption fixture did not enforce its independent-decode precondition')
                if fault.mode == 'drop' and fault.dropped == 0:
                    raise AssertionError('The dropped lane was not exercised')
                if fault.mode not in ('drop', 'clean') and fault.changed == 0:
                    raise AssertionError('A configured corrupt lane did not change real wire bytes')
                if scenario == 'repeats' and max(fault.seen.values()) < 3:
                    raise AssertionError('No real packet crossed the lane as three automatic repeat copies')
        if self.closed_connections:
            wait_for_diode('interrupted serial lanes to reconnect',
                           lambda: all(bridge._tx_interface is not None and bridge._tx_interface is not connection
                                       for bridge, connection in self.closed_connections))
            self.closed_connections.clear()

    def queue_message(self, text: str) -> None:
        """Submit a user's message without assuming it can reach Receiver across a deliberately broken route."""
        tx = self.window.transmitter._conversation_page
        if tx.selected_address != self.peer_address or not tx.send_button.isEnabled():
            raise AssertionError('The serial test has no selected, writable peer contact')
        QTest.keyClicks(tx.message_input, text)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        self.authenticate_message_send(self.password_old)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('The user message was not queued through the normal composer')

    def queue_unrecoverable_command(self, nickname: str) -> None:
        """Submit a real authenticated nickname command without waiting for its intentionally damaged delivery."""
        tx = self.window.transmitter._conversation_page
        QTest.keyClicks(tx.message_input, f'/nick {nickname}')
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        auth = tx._action_authentication_popover
        if auth is not None:
            QTest.keyClicks(auth.password_input, self.password_old)
            QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        backend = tx.backend
        if backend is None:
            raise AssertionError('The nickname command lost its Source backend')
        self.wait('Source commits and queues the requested nickname command',
                  lambda: backend.contact_list.get_contact_by_address_or_nick(self.peer_address).nick.value == nickname,
                  self.finish_command)

    def queue_serial_messages(self, prefix: str) -> None:
        """Queue adjacent messages before waiting for any Receiver copy."""
        for index in range(3):
            self.queue_message(f'{prefix} {index + 1}')

    def check_serial_messages(self, prefix: str) -> None:
        """Require exactly one ordered copy of every adjacent message, with no duplicates or merged text."""
        expected = [f'{prefix} {index + 1}' for index in range(3)]
        deadline = time.monotonic() + DELIVERY_TIMEOUT_SECONDS

        def delivered() -> bool:
            """Wait for all expected rows while rejecting duplicates and out-of-order delivery."""
            actual = [row.content for row in self.plaintext_rows() if row.content.startswith(prefix)]
            if actual != expected[:len(actual)]:
                raise AssertionError('Parallel or repeated serial packets duplicated, merged, or reordered messages')
            if time.monotonic() >= deadline and actual != expected:
                raise AssertionError(f'Only {len(actual)} of three adjacent messages reached Receiver')
            return actual == expected

        self.wait('three adjacent messages delivered once in order', delivered, self.finish_command)

    def plaintext_rows(self) -> tuple[MessageDisplay, ...]:
        """Read only user plaintext and file rows, allowing normal corruption warnings in the system log."""
        state = self.window.receiver._conversation_page._conversation_state
        return tuple(row for row in state.live_messages_by_uid.get(self.contact_uid(), [])
                     if not row.system and not row.event)

    def reconnect_serial_lane(self) -> None:
        """Break one real simulator-to-reader connection per direction and let its live bridge reconnect."""
        for panel in self.window._diode_panels:
            bridge     = next(iter(panel._bridges.values()))
            connection = bridge._tx_interface
            if connection is None:
                raise AssertionError('The lane to reconnect has no active receive socket')
            self.closed_connections.append((bridge, connection))
            connection.close()
