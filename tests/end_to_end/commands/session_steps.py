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

from contextlib import contextmanager
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator, Optional as O
from unittest.mock import patch

from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QPushButton

from src.common.statics import CryptoVarLength, MAX_PASSWORD_INPUT_LENGTH
from src.gui.common.master_key_login import MasterKeyLoginPageBase
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.receiver.common import SYSTEM_LOG_UID
from tests.end_to_end.common.e2e_settings import (
    GUI_INACTIVITY_LOCK_MULTIPLIER,
    GUI_INACTIVITY_LOCK_SLACK_SECONDS,
    GUI_LOCK_TIMEOUT_SECONDS,
    GUI_UNLOCK_TIMEOUT_SECONDS,
)
from tests.end_to_end.common.gui_input import paste_text
from tests.end_to_end.common.presence_steps import PresenceSteps
from tests.end_to_end.common.hybrid_kex_worker import publish, read_record
from tests.end_to_end.common.statics import User


def inactivity_time(path: Path) -> float:
    """Read the frozen monotonic clock shared with the Receiver output process."""
    record = read_record(path)
    return 1_000_000.0 + (float(record['seconds']) if record is not None else 0.0)


@contextmanager
def control_inactivity_clocks(shared: Path, side: User) -> Iterator[None]:
    """Replace endpoint inactivity clocks before Receiver forks, leaving Qt and network clocks running."""
    transmitter = partial(inactivity_time, shared / f'{side}.transmitter_idle.json')
    receiver    = partial(inactivity_time, shared / f'{side}.receiver_idle.json')
    clock       = SimpleNamespace(monotonic=receiver, sleep=time.sleep, time=time.time)
    with (patch('src.gui.transmitter.backend_and_state.transmitter_backend.monotonic', transmitter),
          patch('src.database.db_settings.time', clock),
          patch('src.backend.receiver.process_output.time', clock),
          patch('src.backend.receiver.commands.handle_command_datagram.time', clock),
          patch('src.backend.receiver.messages.handle_message_datagram.time', clock)):
        yield


# noinspection PyProtectedMember
class SessionSteps(PresenceSteps):
    """Exercise lock, password changes, and local-key replacement in both GUIs."""

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float,
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.password_old = f'test-only-hybrid-{side}-password'
        self.password_new = f'test-only-hybrid-{side}-updated-password'
        self.initial_key_digest = ''

    def login_page(self, endpoint: str) -> MasterKeyLoginPageBase:
        """Return the visible login widget for one endpoint."""
        window: LocalTestMainWindow = self.window
        if endpoint not in ('transmitter', 'receiver'):
            raise AssertionError(f'Unknown login endpoint {endpoint}')
        shell = window.transmitter if endpoint == 'transmitter' else window.receiver
        page  = shell._login_page
        if shell._stack.currentWidget() is not page:
            raise AssertionError(f'{endpoint} login page was not visible')
        return page

    def submit_login(self, endpoint: str, password: str) -> None:
        """Enter a password and press the endpoint's normal Unlock button."""
        page = self.login_page(endpoint)
        page._password.clear()
        QTest.keyClicks(page._password, password)
        QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)

    def wait_for_inactivity_lock(self, *, receiver_unlock_time: O[int] = None) -> None:
        """Wait for automatic locking, hide both transcripts, and optionally test unlocking."""
        tx       = self.window.transmitter
        rx       = self.window.receiver
        selected = tx._conversation_page.selected_address
        uid      = rx._conversation_page._conversation_state.active_uid

        lock_timeout = int(tx.backend.settings.auto_lock_timeout)
        deadline     = (time.monotonic() + GUI_INACTIVITY_LOCK_MULTIPLIER * lock_timeout
                        + GUI_INACTIVITY_LOCK_SLACK_SECONDS)

        locked_since : O[float] = None

        def locked() -> bool:
            """Require real login pages without triggering either lock button."""
            nonlocal locked_since
            now = time.monotonic()
            if now >= deadline:
                raise AssertionError('The inactivity timeout did not lock both endpoints')
            if (tx._stack.currentWidget() is not tx._login_page
                    or rx._stack.currentWidget() is not rx._login_page):
                return False
            locked_at = locked_since
            if locked_at is None:
                locked_at    = now
                locked_since = locked_at
            # Receiver may already have locked itself before Source's queued lock
            # arrives. Let normal GUI polling consume it before instant test typing.
            settle_seconds = 2 * int(rx._conversation_refresh_timer.interval()) / 1000
            return now - locked_at >= settle_seconds

        def inspect_lock() -> None:
            """Reject exposed transcripts before authenticating the retained conversations."""
            if tx._conversation_page.message_view.isVisible() or rx._conversation_page._messages.isVisible():
                raise AssertionError('An automatically locked endpoint still exposed its conversation')
            if self.expected_method == 'unlock':
                if receiver_unlock_time is not None:
                    publish(self.file(self.side, 'receiver_idle'), {'seconds': str(receiver_unlock_time)})
                self._check_wrong_unlock(selected, uid)
            else:
                self.finish_command()

        self.wait('inactivity locks both endpoints without a manual lock action', locked, inspect_lock)

    def check_default_inactivity_lock(self) -> None:
        """Observe both endpoints just before five minutes, then let each clock reach the deadline."""
        tx = self.window.transmitter
        rx = self.window.receiver
        publish(self.file(self.side, 'transmitter_idle'), {'seconds': '299'})
        publish(self.file(self.side, 'receiver_idle'), {'seconds': '299'})
        # Let Receiver drain its worker's lock requests while both clocks are still at 299 seconds.
        receiver_refresh = int(rx._conversation_refresh_timer.interval()) / 1000
        before_timeout   = time.monotonic() + 2 * receiver_refresh

        def still_unlocked() -> bool:
            """Give both clocks time to be checked while frozen at four minutes and 59 seconds."""
            if (tx._stack.currentWidget() is not tx._conversation_page
                    or rx._stack.currentWidget() is not rx._conversation_page):
                raise AssertionError('An endpoint locked before five minutes')
            return time.monotonic() >= before_timeout

        def expect_lock(endpoint: str) -> None:
            """Require the endpoint's own clock to bring up Unlock and hide the conversation."""
            shell    = rx if endpoint == 'receiver' else tx
            deadline = time.monotonic() + GUI_LOCK_TIMEOUT_SECONDS
            publish(self.file(self.side, f'{endpoint}_idle'), {'seconds': '300'})

            def locked() -> bool:
                """Require the visible login screen at the deadline without a Lock click."""
                if endpoint == 'receiver' and tx._stack.currentWidget() is not tx._conversation_page:
                    raise AssertionError('Transmitter locked before Receiver could lock independently')
                if time.monotonic() >= deadline:
                    raise AssertionError(f'{endpoint} stayed open at five minutes of inactivity')
                return shell._stack.currentWidget() is shell._login_page

            def check_transcript() -> None:
                """Check the transcript is hidden before moving on to Transmitter's clock."""
                messages = rx._conversation_page._messages if endpoint == 'receiver' else tx._conversation_page.message_view
                if messages.isVisible() or not self.login_page(endpoint)._unlock_button.isVisible():
                    raise AssertionError(f'{endpoint} did not hide its conversation behind Unlock')
                if endpoint == 'receiver':
                    expect_lock('transmitter')
                else:
                    self.finish_command()

            self.wait(f'{endpoint} locks at five minutes', locked, check_transcript)

        self.wait('both endpoints stay open before five minutes', still_unlocked, lambda: expect_lock('receiver'))

    def observe_unlocked_period(self, *, duration: float) -> None:
        """Keep both endpoints under observation without generating local input or packets."""
        tx       = self.window.transmitter
        rx       = self.window.receiver
        deadline = time.monotonic() + duration

        def still_unlocked() -> bool:
            """Fail even a transient lock before the requested observation ends."""
            for endpoint, shell in (('Transmitter', tx), ('Receiver', rx)):
                if shell._stack.currentWidget() is not shell._conversation_page:
                    raise AssertionError(f'{endpoint} locked during its fresh or disabled inactivity period')
            return time.monotonic() >= deadline

        self.wait('both endpoints remain unlocked for the requested inactivity period', still_unlocked, self.finish_command)

    def keep_transmitter_active(self, *, duration: float) -> None:
        """Keep Transmitter unlocked with real keyboard or pointer input beyond its timeout."""
        tx            = self.window.transmitter
        field         = tx._conversation_page.message_input
        window        = self.window.windowHandle()
        started       = time.monotonic()
        next_activity = started
        pulse         = 0

        def active() -> bool:
            """Send only local input so Receiver can still exercise its independent fallback."""
            nonlocal next_activity, pulse
            now = time.monotonic()
            if tx._stack.currentWidget() is not tx._conversation_page:
                raise AssertionError(f'Transmitter locked despite {self.expected_method} activity')
            if now - started >= duration:
                return True
            if now >= next_activity:
                if self.expected_method == 'keyboard':
                    QTest.keyClick(field, Qt.Key.Key_Left)
                elif self.expected_method == 'pointer':
                    # The QWidget overload can move the desktop cursor without delivering a Qt event.
                    point = field.viewport().mapTo(self.window, QPoint(8 + pulse % 2 * 8, 8))
                    QTest.mouseMove(window, point)
                else:
                    raise AssertionError('Local activity must use keyboard or pointer input')
                pulse += 1
                next_activity = now + 1
            return False

        self.wait('local input postpones Transmitter locking beyond its original timeout', active, self.finish_command)

    def send_activity_messages(self, *, duration: float) -> None:
        """Send ordinary messages regularly while requiring both local endpoints to stay unlocked."""
        tx        = self.window.transmitter
        rx        = self.window.receiver
        started   = time.monotonic()
        next_send = started
        sent      = 0
        prefix    = self.expected_text

        def send_next() -> bool:
            """Exercise authenticated Source traffic through the composer and real queues."""
            nonlocal next_send, sent
            now = time.monotonic()
            if (tx._stack.currentWidget() is not tx._conversation_page
                    or rx._stack.currentWidget() is not rx._conversation_page):
                raise AssertionError('An endpoint locked despite regular authenticated Source messages')
            if now - started >= duration:
                saved = rx._backend.load_message_history(self.contact_uid())
                if sum(row.content.startswith(prefix) and row.is_from_user for row in saved) >= 3:
                    return True
                if now - started > duration + 5:
                    raise AssertionError('Source messages did not reach their local Receiver')
                return False
            if now >= next_send:
                QTest.keyClicks(tx._conversation_page.message_input, f'{prefix} {sent}')
                QTest.mouseClick(tx._conversation_page.send_button, Qt.MouseButton.LeftButton)
                if tx._conversation_page.message_input.toPlainText() or tx._conversation_page.status_text != 'Message queued':
                    raise AssertionError('The activity message was not sent through the composer')
                sent += 1
                next_send = now + 1
            return False

        self.wait('authenticated Source traffic keeps Receiver unlocked', send_next, self.finish_command)

    def observe_receiver_fallback(self, *, duration: float) -> None:
        """Keep Transmitter active while Receiver locks independently of peer or Relay activity."""
        tx               = self.window.transmitter
        rx               = self.window.receiver
        started          = time.monotonic()
        next_activity    = started
        locked_at        = None
        messages_at_lock = 0
        remote           = self.expected_method == 'remote'
        prefix           = self.expected_text

        def receiver_locked() -> bool:
            """Require a hidden Receiver transcript while local Transmitter input continues."""
            nonlocal next_activity, locked_at, messages_at_lock
            now = time.monotonic()
            if tx._stack.currentWidget() is not tx._conversation_page:
                raise AssertionError('Transmitter locked before Receiver’s independent fallback was proved')
            saved    = rx._backend.load_message_history(self.contact_uid()) if remote else []
            received = sum(row.content.startswith(prefix) and not row.is_from_user for row in saved)
            if rx._stack.currentWidget() is rx._login_page:
                if rx._conversation_page._messages.isVisible():
                    raise AssertionError('Receiver fallback lock left its transcript visible')
                if locked_at is None:
                    locked_at = now
                    messages_at_lock = received
                    if now - started < self.expected_count:
                        raise AssertionError('Receiver did not begin a fresh inactivity period')
                    if remote and received < 2:
                        raise AssertionError('Receiver locked before the remote traffic was actually received')
            elif locked_at is not None:
                raise AssertionError('Peer or Relay activity unlocked Receiver without authentication')
            if now - started >= duration:
                if locked_at is None:
                    raise AssertionError('Receiver failed to lock while Source was silent')
                if remote and received <= messages_at_lock:
                    raise AssertionError('The peer did not deliver further messages while Receiver was locked')
                return True
            if now >= next_activity:
                QTest.keyClick(tx._conversation_page.message_input, Qt.Key.Key_Left)
                if remote:
                    tabs = self.window.relay._tabs.tabBar()
                    QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(tabs.currentIndex()).center())
                next_activity = now + 1
            return False

        self.wait('Receiver fallback ignores peer messages and Relay activity', receiver_locked, self.finish_command)

    def unlock_receiver_after_inactivity(self) -> None:
        """Authenticate Receiver locally without sending a Source command to reset its timer."""
        rx = self.window.receiver
        if rx._stack.currentWidget() is not rx._login_page:
            raise AssertionError('Receiver was not locked before local authentication')
        self.submit_login('receiver', self.password_old)
        self.wait('local Receiver authentication restores its conversation',
                  lambda: rx._stack.currentWidget() is rx._conversation_page, self.finish_command)

    def lock_unlock(self) -> None:
        """Lock through Transmitter, reject wrong passwords, then restore both views."""
        tx = self.window.transmitter
        rx = self.window.receiver
        selected = tx._conversation_page.selected_address
        receiver_uid = rx._conversation_page._conversation_state.active_uid
        QTest.mouseClick(tx._conversation_page._lock_button, Qt.MouseButton.LeftButton)
        self.wait('both endpoint login pages after lock',
                  lambda: tx._stack.currentWidget() is tx._login_page
                  and rx._stack.currentWidget() is rx._login_page,
                  lambda: self._check_wrong_unlock(selected, receiver_uid))

    def _check_wrong_unlock(self, selected: str, receiver_uid: str) -> None:
        """Reject an incorrect password, or the obsolete password after rekeying."""
        password = self.password_old if self.expected_method == 'new' else 'incorrect-session-password'
        for target_endpoint in ('transmitter', 'receiver'):
            if self.expected_method == 'new':
                page      = self.login_page(target_endpoint)
                oversized = self.password_new.ljust(MAX_PASSWORD_INPUT_LENGTH + 1, 'x')
                page._password.selectAll()
                paste_text(page._password, oversized)
                QTest.mouseClick(page._unlock_button, Qt.MouseButton.LeftButton)
                if (page._password.text() != oversized or 'at most' not in page._status.text()
                        or page._login_thread is not None):
                    raise AssertionError(f'{target_endpoint} altered or tried to authenticate an oversized password')
            self.submit_login(target_endpoint, password)
        self.wait('wrong passwords rejected while locked',
                  lambda: all('Invalid master password' in self.login_page(endpoint)._status.text()
                              for endpoint in ('transmitter', 'receiver')),
                  lambda: self._unlock_both(selected, receiver_uid))

    def _unlock_both(self, selected: str, receiver_uid: str) -> None:
        """Unlock both endpoints with the password expected for this session phase."""
        password = self.password_new if self.expected_method == 'new' else self.password_old
        for endpoint in ('transmitter', 'receiver'):
            self.submit_login(endpoint, password)
        self.unlock_deadline = time.monotonic() + GUI_UNLOCK_TIMEOUT_SECONDS
        self.unlock_last_report = 0.0
        self.wait('same conversations after unlock',
                  lambda: self._unlocked_conversations_match(selected, receiver_uid),
                  self.finish_command)

    def _unlocked_conversations_match(self, selected: str, receiver_uid: str) -> bool:
        tx = self.window.transmitter
        rx = self.window.receiver
        matching = (tx._stack.currentWidget() is tx._conversation_page
                    and rx._stack.currentWidget() is rx._conversation_page
                    and tx._conversation_page.selected_address == selected
                    and rx._conversation_page._conversation_state.active_uid == receiver_uid)
        if matching:
            return True
        if time.monotonic() - self.unlock_last_report >= 2:
            self.unlock_last_report = time.monotonic()
            publish(self.file(self.side, 'unlock_check'), {
                'transmitter_page': type(tx._stack.currentWidget()).__name__,
                'receiver_page': type(rx._stack.currentWidget()).__name__,
                'selected': tx._conversation_page.selected_address,
                'expected_selected': selected,
                'receiver_uid': rx._conversation_page._conversation_state.active_uid,
                'expected_receiver_uid': receiver_uid})
        if time.monotonic() >= self.unlock_deadline:
            raise AssertionError('Conversation selection did not recover after unlock')
        return False

    def change_master_password(self) -> None:
        """Submit old and new passwords through an endpoint's hamburger menu."""
        endpoint = self.expected_target
        page = getattr(self.window, endpoint)._conversation_page
        QTest.mouseClick(page._main_menu_button, Qt.MouseButton.LeftButton)
        menu = page._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError(f'{endpoint} menu did not open')
        buttons = [button for button in menu.findChildren(QPushButton)
                   if button.text() == 'Change Master Password']
        if len(buttons) != 1:
            raise AssertionError(f'{endpoint} password action was missing')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        popover = page._change_master_password_popover
        if popover is None or not popover.isVisible():
            raise AssertionError(f'{endpoint} password form did not open')
        QTest.keyClicks(popover._current_password, self.password_old)
        QTest.keyClicks(popover._new_password, self.password_new)
        QTest.keyClicks(popover._confirm_password, self.password_new)
        ok = next(button for button in popover.findChildren(QPushButton) if button.text() == 'OK')
        if self.expected_method == 'oversized-pastes':
            prefix = 'p' * MAX_PASSWORD_INPUT_LENGTH
            for field, correct in ((popover._current_password, self.password_old),
                                   (popover._new_password, self.password_new),
                                   (popover._confirm_password, self.password_new)):
                oversized = prefix + '1'
                field.selectAll()
                paste_text(field, oversized)
                QTest.mouseClick(ok, Qt.MouseButton.LeftButton)
                if (not popover.isVisible() or field.text() != oversized
                        or 'at most' not in popover._status.text()):
                    raise AssertionError(f'{endpoint} altered or accepted an oversized password change')
                field.selectAll()
                paste_text(field, correct)
        QTest.mouseClick(ok, Qt.MouseButton.LeftButton)
        self.wait(f'{endpoint} password changed',
                  lambda: 'successfully changed' in popover._status.text(),
                  self.finish_command)

    def replace_local_key(self, *, password_changed: bool = True) -> None:
        """Start a new local-key exchange from Transmitter's menu."""
        tx = self.window.transmitter
        page = tx._conversation_page
        QTest.mouseClick(page._main_menu_button, Qt.MouseButton.LeftButton)
        menu = page._main_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('Transmitter menu did not open')
        QTest.mouseClick(menu.new_local_key_item, Qt.MouseButton.LeftButton)
        auth = page._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('New local key did not request authentication')
        password = self.password_new if password_changed else self.password_old
        QTest.keyClicks(auth.password_input, password)
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.wait('replacement local-key page',
                  lambda: tx._stack.currentWidget() is tx._local_key_page,
                  self._send_replacement_key)

    def _send_replacement_key(self) -> None:
        """Transfer the displayed replacement key through both endpoint widgets."""
        tx = self.window.transmitter
        page = tx._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        QTest.mouseClick(page._resend_button, Qt.MouseButton.LeftButton)
        key = ''.join(label.text() for label in page._key_display._chunk_labels)
        if (len(key) != CryptoVarLength.ENCODED_B10_LKPK
                or hashlib.sha256(key.encode('ascii')).hexdigest() == self.initial_key_digest):
            raise AssertionError('Replacement local key did not change')
        self.replacement_local_key = key
        self.wait('Receiver replacement-key page',
                  lambda: self.window.receiver._stack.currentWidget()
                  is self.window.receiver._local_key_page,
                  self._receive_replacement_key)

    def _receive_replacement_key(self) -> None:
        receiver_page = self.window.receiver._local_key_page
        QTest.keyClick(receiver_page._contrast_slider, Qt.Key.Key_End)
        if len(self.initial_key) != CryptoVarLength.ENCODED_B10_LKPK:
            raise AssertionError('Original local key was unavailable for rejection check')
        for index, box in enumerate(receiver_page._key_input._boxes):
            QTest.keyClicks(box, self.initial_key[index * 3:(index + 1) * 3])
        if receiver_page._success_panel.isVisible() or not receiver_page._status.text():
            raise AssertionError('Receiver did not reject the obsolete local key')
        receiver_page._key_input.reset()
        for index, box in enumerate(receiver_page._key_input._boxes):
            QTest.keyClicks(box, self.replacement_local_key[index * 3:(index + 1) * 3])
        if not receiver_page._success_panel.isVisible():
            raise AssertionError('Receiver rejected replacement local key')
        QTest.keyClicks(self.window.transmitter._local_key_page._confirmation_code,
                        receiver_page._confirmation_code.text())
        self.wait('both conversation pages after key replacement',
                  lambda: self.window.transmitter._stack.currentWidget()
                  is self.window.transmitter._conversation_page
                  and self.window.receiver._stack.currentWidget()
                  is self.window.receiver._conversation_page,
                  self.finish_command)

    def check_resumed_state(self) -> None:
        """Require a private restart view while checking saved state and history."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        profiles = tx.backend.list_profiles()
        if len(profiles) != 2 or self.initial_peer_address not in tx.contacts_by_address:
            raise AssertionError('Profiles or main contact did not survive restart')
        if (tx.selected_address is not None
                or rx._conversation_state.active_uid != SYSTEM_LOG_UID):
            raise AssertionError('Restart exposed the previously selected contact')
        if (self.expected_text in tx.message_view.toPlainText()
                or any(message.content == self.expected_text
                       for message in rx._conversation_state.rendered_messages)):
            raise AssertionError('Restart rendered the previous conversation without selection')
        if not self.profile_visible_everywhere(self.expected_profile):
            raise AssertionError('Second profile did not return in all three programs')
        if self.side == User.Alice:
            main = next(profile for profile in profiles if profile.profile_pub_key == self.main_profile_id)
            monday = main.schedule[0]
            if (main.timezone_name != 'Europe/Helsinki' or not monday.enabled
                    or (monday.start_minute, monday.stop_minute) != (1380, 60)):
                raise AssertionError('Saved overnight schedule or time zone was lost')
            if (self.expected_enabled
                    and int(tx.contacts_by_address[self.initial_peer_address].trust_level) != 1):
                raise AssertionError('Main contact trust level was lost')
        if not any(contact.identifier == self.initial_peer_address
                   for contact in rx._conversation_state.conversations_by_uid.values()):
            raise AssertionError('Receiver contact was lost')
        self.wait('pre-restart message in encrypted Receiver log',
                  lambda: any(message.content == self.expected_text
                              for message in self.persisted_messages()),
                  self.finish_command)
