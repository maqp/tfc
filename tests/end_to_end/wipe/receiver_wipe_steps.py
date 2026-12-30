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

import time

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel

from src.database.db_logs import MessageLog
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.receiver.main_window.main_menu import ReceiverHamburgerMenu
from src.gui.transmitter.main_window.wipe_confirmation_popover import WipeConfirmationPopover
from tests.end_to_end.common.e2e_settings import (
    GUI_UPDATE_TIMEOUT_SECONDS,
    PROCESS_SHUTDOWN_TIMEOUT_SECONDS,
    RESUME_LOGIN_TIMEOUT_SECONDS,
)
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


# noinspection PyProtectedMember
class ReceiverWipeJourney(PreparedUsersJourney):
    """Use Receiver's local wipe controls and register only the erased Receiver afterward."""

    def ready(self, window: LocalTestMainWindow) -> None:
        """Use ordinary saved-user login unless this Receiver alone was wiped."""
        if not self.file(self.side, 'receiver_wiped').exists():
            super().ready(window)
            return
        self.window = window
        self.guarded(self.register_wiped_receiver)

    def register_wiped_receiver(self) -> None:
        """Require fresh Receiver registration while preserving Transmitter's existing login."""
        tx = self.login_page('transmitter')
        rx = self.login_page('receiver')
        if tx._password_confirm.isVisible() or not rx._password_confirm.isVisible():
            raise AssertionError('Receiver-only wipe did not preserve the separate registration states')
        self.submit_login('transmitter', self.password_old)
        QTest.keyClicks(rx._password_confirm, self.password_new)
        self.submit_login('receiver', self.password_new)
        self.resume_navigation_deadline = time.monotonic() + RESUME_LOGIN_TIMEOUT_SECONDS
        self.later(self.resume_navigation)

    def resume_state(self) -> None:
        """Require empty Receiver stores and the original Transmitter identity after registration."""
        if not self.file(self.side, 'receiver_wiped').exists():
            super().resume_state()
            return
        window: LocalTestMainWindow = self.window

        tx = window.transmitter.backend
        rx = window.receiver.backend
        if tx is None or rx is None:
            raise AssertionError('Fresh Receiver registration did not start both endpoint backends')
        saved_messages = list(MessageLog(rx.master_key, rx.settings))
        if rx.list_conversations() or rx.contact_list or rx.group_list or rx.local_key_db.has_keyset or saved_messages:
            raise AssertionError('Fresh Receiver registration retained old contacts, groups, keys, or logs')
        state = window.receiver._conversation_page._conversation_state
        if state.conversations_by_uid or any(state.live_messages_by_uid.values()):
            raise AssertionError('Fresh Receiver registration displayed an old conversation')

        self.own_address  = self.required_record(self.side, 'address')['address']
        self.peer_address = self.required_record(self.other, 'address')['address']

        profiles = tx.list_profiles()
        if len(profiles) != 1 or profiles[0].onion_address != self.own_address or len(tx.list_contacts()) != 3:
            raise AssertionError('Receiver wipe changed Transmitter profiles or contacts')
        publish(self.file(self.side, 'receiver_registered'), {'empty': 'true'})
        publish(self.file(self.side, 'ready'), {'address': self.own_address})
        self.poll_commands()

    def run_command(self, command: dict[str, str]) -> None:
        """Expose local Receiver wipe actions alongside the normal saved-user workflows."""
        if command['action'] not in ('receiver_wipe', 'send_after_receiver_wipe',
                                     'interrupt_receiver', 'retry_receiver_wipe'):
            super().run_command(command)
            return
        self.last_command = command['id']
        self.pending_id   = command['id']

        if command['action'] == 'receiver_wipe':
            self.exercise_receiver_wipe(command['method'])
        elif command['action'] == 'send_after_receiver_wipe':
            self.send_after_receiver_wipe(command['text'])
        elif command['action'] == 'interrupt_receiver':
            self.interrupt_receiver(command['text'])
        else:
            self.retry_receiver_wipe()
        self.finish_command()

    def interrupt_receiver(self, text: str) -> None:
        """Kill a running Receiver worker while a delivered message is visible."""
        window: LocalTestMainWindow = self.window

        receiver = window.receiver
        backend  = receiver.backend
        page     = receiver._conversation_page
        login    = receiver._login_page
        if backend is None or not page.isVisible() or text not in page._messages.toPlainText():
            raise AssertionError('Receiver must be displaying the delivered conversation before interruption')
        processes = tuple(backend.process_list)
        if not processes or not all(process.is_alive() for process in processes):
            raise AssertionError('Receiver workers were not all running before interruption')
        processes[0].kill()

        deadline = time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS
        while not login.isVisible() and time.monotonic() < deadline:
            QTest.qWait(25)
        status = login._status.text()
        if (not login.isVisible() or login.isEnabled() or page.isVisible()
                or 'Restart Receiver Program to continue.' not in status or text in status):
            raise AssertionError(f'Receiver did not hide the conversation and require restart: {status!r}')
        if any(process.is_alive() for process in processes):
            raise AssertionError('Receiver left workers running after requiring restart')

    def retry_receiver_wipe(self) -> None:
        """Close Receiver again after the failed deletion and require the confirmed wipe to finish."""
        window: LocalTestMainWindow = self.window

        receiver = window.receiver
        if not receiver.isVisible() or not receiver.wipe_requested:
            raise AssertionError('Receiver did not retain the confirmed wipe after the failed close')
        if not receiver.close() or receiver.isVisible():
            raise AssertionError('Closing Receiver again did not finish the confirmed wipe')

    def send_after_receiver_wipe(self, text: str) -> None:
        """Send from the surviving Transmitter without waiting for the erased Receiver's echo."""
        window: LocalTestMainWindow = self.window

        tx = window.transmitter._conversation_page
        if window.receiver.isVisible() or not window.receiver.wipe_requested or not tx.send_button.isEnabled():
            raise AssertionError('Sending after Receiver wipe requires the surviving Transmitter session')
        QTest.keyClicks(tx.message_input, text)
        QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
        if tx.message_input.toPlainText() or tx._status.text() != 'Message queued':
            raise AssertionError('Receiver wipe stopped Transmitter from queueing a normal message')

    def open_receiver_wipe(self) -> WipeConfirmationPopover:
        """Open Receiver's menu and require a warning limited to Destination Computer data."""
        window: LocalTestMainWindow = self.window

        page = window.receiver._conversation_page
        QTest.mouseClick(page._main_menu_button, Qt.MouseButton.LeftButton)
        menu = page._main_menu
        if not isinstance(menu, ReceiverHamburgerMenu) or not menu.isVisible():
            raise AssertionError('Receiver main menu did not open')
        QTest.mouseClick(menu.wipe_item, Qt.MouseButton.LeftButton)
        popovers = [popover for popover in page.findChildren(WipeConfirmationPopover) if popover.isVisible()]
        if len(popovers) != 1:
            raise AssertionError('Receiver did not ask for explicit wipe confirmation')
        popover = popovers[0]
        labels  = [label.text() for label in popover.findChildren(QLabel)]
        if not any('Receiver Program data on Destination Computer' in label
                   and 'Local testing will keep the system running.' in label for label in labels):
            raise AssertionError('Receiver wipe warning did not explain its scope and local-test behavior')
        if (not popover.cancel_button.isVisible() or not popover.wipe_button.isVisible()
                or window.receiver.wipe_requested or window.transmitter.wipe_requested):
            raise AssertionError('Opening wipe confirmation began deletion or hid an explicit choice')
        return popover

    def exercise_receiver_wipe(self, method: str) -> None:
        """Dismiss the warning or confirm real deletion only after Receiver workers have stopped."""
        window: LocalTestMainWindow = self.window

        receiver = window.receiver
        backend  = receiver.backend
        if backend is None:
            raise AssertionError('Receiver wipe requires a running backend')
        processes = tuple(backend.process_list)
        if not processes or not all(process.is_alive() for process in processes):
            raise AssertionError('Receiver workers were not running before opening wipe')
        page = receiver._conversation_page
        if method == 'deletion_failure':
            # Only Transmitter can select Receiver's System Log while the link is running.
            QTest.mouseClick(window.transmitter._conversation_page.system_log_button, Qt.MouseButton.LeftButton)
            deadline = time.monotonic() + GUI_UPDATE_TIMEOUT_SECONDS
            while not page.system_log_indicator.isChecked() and time.monotonic() < deadline:
                QTest.qWait(25)
            if not page.system_log_indicator.isChecked():
                raise AssertionError('Transmitter did not open System Log on Receiver')
        popover = self.open_receiver_wipe()

        if method == 'confirm':
            QTest.mouseClick(popover.wipe_button, Qt.MouseButton.LeftButton)
            deadline = time.monotonic() + PROCESS_SHUTDOWN_TIMEOUT_SECONDS
            while receiver.isVisible() and time.monotonic() < deadline:
                QTest.qWait(25)
            if receiver.isVisible() or not receiver.wipe_requested:
                raise AssertionError('Confirmed Receiver wipe did not close the Receiver')
            receipt = read_record(self.file(self.side, 'receiver_wiped'))
            if receipt != {'workers_stopped_before_deletion': 'true'}:
                raise AssertionError('Receiver closed without completing the guarded deletion')
        elif method == 'deletion_failure':
            QTest.mouseClick(popover.wipe_button, Qt.MouseButton.LeftButton)
            blocked = self.file(self.side, 'wipe_blocked')
            deadline = time.monotonic() + PROCESS_SHUTDOWN_TIMEOUT_SECONDS
            while not blocked.exists() and time.monotonic() < deadline:
                QTest.qWait(25)
            if not blocked.exists():
                raise AssertionError('Receiver did not attempt to delete the blocked file')

            failure = 'Wipe failed: Could not securely delete'
            log     = page._messages.toPlainText()
            if not page._messages.isVisible() or failure not in log or '.rx_00_wipe_blocked' not in log:
                raise AssertionError(f'Receiver did not show the deletion failure in System Log: {log!r}')
            if not receiver.isVisible() or not receiver.wipe_requested or any(p.is_alive() for p in processes):
                raise AssertionError('Failed wipe did not retain its intent with Receiver workers stopped')
        else:
            if method == 'cancel':
                QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
            elif method == 'escape':
                QTest.keyClick(popover, Qt.Key.Key_Escape)
            elif method == 'close':
                popover.close()
            else:
                raise AssertionError('Unknown Receiver wipe confirmation action')
            QTest.qWait(300)
            if (receiver._conversation_page._wipe_confirmation_handle.is_open()
                    or receiver.wipe_requested or not receiver.isVisible()):
                raise AssertionError('Dismissing Receiver wipe did not keep its session open')
            if not all(process.is_alive() for process in processes) or self.file(self.side, 'receiver_wiped').exists():
                raise AssertionError('Dismissing Receiver wipe stopped its workers or deleted data')

        for sibling in (window.transmitter, window.relay):
            if (not sibling.isVisible() or sibling.backend is None
                    or not all(process.is_alive() for process in sibling.backend.process_list)):
                raise AssertionError('Receiver wipe stopped Transmitter or Relay')
        if window.transmitter.wipe_requested or self.file(self.side, 'poweroff_mocked').exists():
            raise AssertionError('Receiver-only local-test wipe requested a full wipe or host shutdown')
