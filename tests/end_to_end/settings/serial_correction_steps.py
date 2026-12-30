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

import json
import time

from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLineEdit

from src.common.gateway.reed_solomon import RSCodec, ReedSolomonError
from src.gui.local_testing.local_testing import LocalTestMainWindow

from tests.end_to_end.common.e2e_settings import GUI_UPDATE_TIMEOUT_SECONDS


if TYPE_CHECKING:
    from src.gui.local_testing.data_diode_sim import DataDiodeBridge
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


def wait_for_serial(description: str, ready: Callable[[], bool]) -> None:
    """Keep the GUI running while a serial settings write or local message settles."""
    deadline = time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if ready():
            return
        QTest.qWait(25)
    raise AssertionError(f'Timed out waiting for {description}')


class SerialCodecObserver:
    """Inspect real diode bytes without changing packet generation or delivery."""

    def __init__(self,
                 prepare_packet : Callable[[bytes], tuple[str, bytes, bool]],
                 correction     : int,
                 ) -> None:
        """Retain one bridge's normal wire handling and expected running codec."""
        self.prepare_packet = prepare_packet
        self.correction     = correction
        self.packets        = 0
        self.invalid        = 0

    def observe(self, packet: bytes) -> tuple[str, bytes, bool]:
        """Count payload frames and validate their unchanged Reed-Solomon parity bytes."""
        # Short readiness frames do not carry the user's encrypted payload.
        if len(packet) >= 100:
            self.packets += 1
            codec = RSCodec(2 * self.correction)
            try:
                decoded, _ = codec.decode(packet)
            except ReedSolomonError:
                self.invalid += 1
            else:
                if bytes(codec.encode(decoded)) != packet:
                    self.invalid += 1
        return self.prepare_packet(packet)


def check_serial_session(window     : LocalTestMainWindow,
                         configured : int,
                         active     : int,
                         ) -> None:
    """Check saved choices on all three programs separately from their running codec."""
    gateways = []
    for backend in (window.transmitter.backend, window.relay.backend, window.receiver.backend):
        if backend is None:
            raise AssertionError('Serial-setting checks require all three running backends')
        gateways.append(backend.gateway)

    def saved_on_all_programs() -> bool:
        """Wait for asynchronous Relay and Receiver updates to reach their Gateway JSON files."""
        return all(json.loads(Path(entry.settings.file_name).read_text())['serial_error_correction'] == configured
                   for entry in gateways)

    wait_for_serial(f'serial correction {configured} saved by all programs', saved_on_all_programs)
    for gateway in gateways:
        if int(gateway.settings.session_serial_error_correction) != active:
            raise AssertionError(f'{gateway.settings.program_id}: the running connection did not retain correction {active}')


# noinspection PyProtectedMember
def send_with_running_codec(journey: 'PreparedUsersJourney', correction: int) -> None:
    """Send a real message and validate both diode directions before its local Receiver displays it."""
    window = journey.window
    tx     = window.transmitter._conversation_page
    if tx.selected_address != journey.peer_address or not tx.send_button.isEnabled():
        raise AssertionError('Serial transport needs the selected, writable peer conversation')
    observers: list[SerialCodecObserver] = []
    with ExitStack() as patches:
        for panel in window._diode_panels:
            if not panel._bridges:
                raise AssertionError('Serial transport did not start a simulated diode bridge')
            bridges: list[DataDiodeBridge] = list(panel._bridges.values())
            for bridge in bridges:
                observer = SerialCodecObserver(bridge._prepare_packet, correction)
                observers.append(observer)
                patches.enter_context(patch.object(bridge, '_prepare_packet', side_effect=observer.observe))
        QTest.keyClicks(tx.message_input, journey.expected_text)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        journey.authenticate_message_send(journey.password_old)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('The serial-codec probe was not queued through the real composer')

        # noinspection PyProtectedMember
        def local_copy_received() -> bool:
            """Wait for the actual local Receiver copy after both physical transport directions."""
            state = window.receiver._conversation_page._conversation_state
            messages = state.live_messages_by_uid.get(journey.contact_uid(), [])
            return any(message.content == journey.expected_text and message.is_from_user for message in messages)

        wait_for_serial('message delivered through the running serial codec', local_copy_received)
    if not observers or any(observer.packets == 0 or observer.invalid for observer in observers):
        raise AssertionError('Real diode traffic did not use the expected active serial codec')


# noinspection PyProtectedMember
def reject_serial_input(journey: 'PreparedUsersJourney') -> None:
    """Reject the complete invalid edit without saving an earlier valid change."""
    window = journey.window
    tx     = window.transmitter._conversation_page
    dialog = tx._settings_dialog
    if dialog is None or tx.backend is None:
        raise AssertionError('Invalid serial input requires the open authenticated Settings dialog')
    _, control = dialog._controls['serial_error_correction']
    if not isinstance(control, QLineEdit):
        raise AssertionError('Serial error correction did not offer its whole-input text editor')
    dialog._scroll.ensureWidgetVisible(control)
    control.selectAll()
    QTest.keyClick(control, Qt.Key.Key_Backspace)
    QTest.keyClicks(control, journey.expected_text)
    if control.text() != journey.expected_text:
        raise AssertionError('Serial error correction changed the complete draft')
    before = [(setting.key, setting.value) for setting in tx.backend.list_system_settings()]
    files: dict[Path, bytes] = {}
    for backend in (window.transmitter.backend, window.relay.backend, window.receiver.backend):
        if backend is None:
            raise AssertionError('Serial input rejection needs all three backends')
        path = Path(backend.gateway.settings.file_name)
        files[path] = path.read_bytes()
    QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
    authentication = dialog._settings_authentication_popover
    if authentication is not None:
        QTest.keyClicks(authentication.password_input, journey.password_old)
        QTest.mouseClick(authentication.authenticate_button, Qt.MouseButton.LeftButton)
    expected = ('between 1 and 127' if journey.expected_method == 'reject-zero'
                else 'whole number using digits 0-9')
    if (tx._settings_dialog is not dialog or not dialog.isVisible()
            or dialog._settings_authentication_popover is not None
            or not dialog._status.isVisible() or expected not in dialog._status.text()
            or control.text() != journey.expected_text):
        raise AssertionError('Invalid serial input was accepted, hidden, or lost its correction draft')
    after = [(setting.key, setting.value) for setting in tx.backend.list_system_settings()]
    if before != after or any(path.read_bytes() != content for path, content in files.items()):
        raise AssertionError('A rejected serial draft partially saved another setting or overwrote Gateway JSON')


def exercise_serial_correction(journey: 'PreparedUsersJourney') -> None:
    """Inspect serial settings or deliver a user message through the real running codec."""
    method = journey.expected_method
    if method == 'state':
        check_serial_session(journey.window, int(journey.expected_value), int(journey.expected_keep))
    elif method == 'send':
        send_with_running_codec(journey, int(journey.expected_value))
    elif method in ('reject', 'reject-zero'):
        reject_serial_input(journey)
    else:
        raise AssertionError('Unknown serial-correction scenario')
    journey.finish_command()
