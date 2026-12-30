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

from pathlib import Path
from typing import Optional as O

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest

from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.database.db_local_key import LocalKeyDB
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.gui.transmitter.main_window.main_menu import HamburgerMenu
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney
from tests.end_to_end.common.statics import User
from tests.end_to_end.local_keys.decimal_key_steps import clear_key_fields


# noinspection PyProtectedMember
class LocalKeyCandidateJourney(PreparedUsersJourney):
    """Replace pending local-key candidates using real UI actions and replayed Relay packets."""

    def __init__(self,
                 side        : User,
                 shared      : Path,
                 working     : Path,
                 deadline    : float,
                 router_port : int,
                 ) -> None:
        """Retain only the earlier candidate needed for the replay and stale-completion checks."""
        super().__init__(side, shared, working, deadline, router_port)
        self.candidate_key = ''
        self.previous_key  = ''
        self.previous_code = ''

        self.previous_packet : O[DatagramReceiverLocalKey] = None
        self.previous_hash   : O[LKPKHash]                 = None

    def run_command(self, command: dict[str, str]) -> None:
        """Drive candidate actions while preserving the normal saved-user command dispatcher."""
        actions = {'start_key_attempt': self.start_key_attempt,
                   'remember_key_candidate': self.remember_key_candidate,
                   'resend_key_candidate': self.resend_key_candidate,
                   'cancel_key_attempt': self.cancel_key_attempt,
                   'reject_old_key_candidate': self.reject_old_key_candidate,
                   'import_active_key_candidate': self.import_active_key_candidate,
                   'confirm_active_key_candidate': self.confirm_active_key_candidate,
                   'check_installed_key_candidate': self.check_installed_key_candidate}
        if command['action'] not in actions:
            super().run_command(command)
            return
        self.last_command    = command['id']
        self.pending_id      = command['id']
        self.stage           = command['action']
        self.expected_method = command.get('method', '')
        actions[command['action']]()

    def start_key_attempt(self) -> None:
        """Open New Local Key and authenticate a fresh attempt from the conversation menu."""
        page = self.window.transmitter._conversation_page
        QTest.mouseClick(page.main_menu_button, Qt.MouseButton.LeftButton)
        menu = page._main_menu
        if not isinstance(menu, HamburgerMenu) or not menu.isVisible():
            raise AssertionError('New Local Key menu was not available')
        QTest.mouseClick(menu.new_local_key_item, Qt.MouseButton.LeftButton)
        self.authenticate_history_action()
        tx = self.window.transmitter
        self.wait('new local-key attempt opens',
                  lambda: tx._stack.currentWidget() is tx._local_key_page, self.send_key_candidate)

    def send_key_candidate(self) -> None:
        """Generate a key through Send or New Local Key and wait for Receiver's cleared input."""
        page = self.window.transmitter._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        QTest.mouseClick(page._resend_button, Qt.MouseButton.LeftButton)
        self.candidate_key = ''.join(label.text() for label in page._key_display._chunk_labels)
        if len(self.candidate_key) != 87 or self.candidate_key == self.previous_key or page._confirmation_code.text():
            raise AssertionError('Sending a new candidate reused the old key or confirmation input')
        rx = self.window.receiver

        def new_candidate() -> bool:
            """Require new ciphertext, cleared chunks, and no confirmation from the previous import."""
            backend = rx.backend
            if backend is None or rx._stack.currentWidget() is not rx._local_key_page:
                return False
            candidate = backend.local_key_datagram_cache.latest_datagram()
            if candidate is None:
                return False
            if self.previous_packet is not None and candidate.datagram_hash == self.previous_packet.datagram_hash:
                return False
            return (not rx._local_key_page._key_input.key_text()
                    and not rx._local_key_page._success_panel.isVisible()
                    and not rx._local_key_page._confirmation_code.text())

        self.wait('Receiver replaces the pending key candidate', new_candidate, self.finish_command)

    def enter_candidate(self, key: str) -> None:
        """Type a protection key through Receiver's normal decimal fields."""
        page = self.window.receiver._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        clear_key_fields(page)
        for index, box in enumerate(page._key_input._boxes):
            QTest.keyClicks(box, key[index * 3:(index + 1) * 3])

    def remember_key_candidate(self) -> None:
        """Keep the authentic ciphertext and either import its key or leave a partially typed attempt."""
        backend = self.window.receiver.backend
        if backend is None:
            raise AssertionError('Receiver backend was unavailable')
        self.previous_packet = backend.local_key_datagram_cache.latest_datagram()
        if self.previous_packet is None:
            raise AssertionError('Receiver had no candidate ciphertext to replay')
        self.previous_key = self.candidate_key
        if self.expected_method == 'import':
            self.enter_candidate(self.previous_key)
            page = self.window.receiver._local_key_page
            if not page._success_panel.isVisible() or len(page._confirmation_code.text()) != 2:
                raise AssertionError('The first candidate did not display a real confirmation')
            self.previous_code = page._confirmation_code.text()
        elif self.expected_method == 'partial':
            page = self.window.receiver._local_key_page
            QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
            QTest.keyClicks(page._key_input._boxes[0], self.previous_key[:3])
            if page._key_input.key_text() != self.previous_key[:3]:
                raise AssertionError('The unfinished candidate did not retain its typed chunk')
        else:
            raise AssertionError('Unknown candidate-entry stage')
        self.previous_hash = backend.local_key_db.lkpk_hash
        self.finish_command()

    def resend_key_candidate(self) -> None:
        """Press New Local Key while the first candidate remains unconfirmed."""
        page = self.window.transmitter._local_key_page
        if page._resend_button.text() != 'New Local Key' or not page._resend_button.isEnabled():
            raise AssertionError('The current attempt did not offer New Local Key')
        self.send_key_candidate()

    def cancel_key_attempt(self) -> None:
        """Cancel Source's unconfirmed attempt and revoke its pending confirmation."""
        tx = self.window.transmitter
        QTest.mouseClick(tx._local_key_page._cancel_button, Qt.MouseButton.LeftButton)
        if tx._stack.currentWidget() is not tx._conversation_page or tx.backend is None or tx.backend.has_pending_local_key:
            raise AssertionError('Cancel did not revoke the current Source key attempt')
        self.finish_command()

    def reject_old_key_candidate(self) -> None:
        """Replay old ciphertext and try its protection key and confirmation against the active attempt."""
        rx      = self.window.receiver
        tx      = self.window.transmitter
        relay   = self.window.relay._backend
        backend = rx.backend
        if relay is None or backend is None or self.previous_packet is None:
            raise AssertionError('The old key replay was missing its live endpoints or ciphertext')
        candidate = backend.local_key_datagram_cache.latest_datagram()
        if candidate is None:
            raise AssertionError('The replacement candidate disappeared before replay')
        relay.queues.from_txp_to_rxp_datagram_local_key.put(self.previous_packet)
        if self.previous_code:
            field = tx._local_key_page._confirmation_code
            QTest.mouseClick(field, Qt.MouseButton.LeftButton)
            QTest.keyClicks(field, self.previous_code)
            if tx._local_key_page._status.text() != 'Incorrect confirmation code':
                raise AssertionError('Source accepted an older candidate confirmation')
        self.enter_candidate(self.previous_key)
        expected_error = ('Entered an old local key protection key.' if self.previous_code
                          else 'Incorrect local key protection key.')
        if rx._local_key_page._status.text() != expected_error or rx._local_key_page._success_panel.isVisible():
            raise AssertionError('Receiver accepted an obsolete protection key or omitted its error')
        until = time.monotonic() + 1.5

        def unchanged() -> bool:
            """Keep the new candidate and both setup pages while the replay crosses the actual Relay route."""
            pending = backend.local_key_datagram_cache.latest_datagram()
            if (pending is None or pending.datagram_hash != candidate.datagram_hash
                    or tx._stack.currentWidget() is not tx._local_key_page
                    or rx._stack.currentWidget() is not rx._local_key_page
                    or tx.backend is None or not tx.backend.has_pending_local_key
                    or backend.local_key_db.lkpk_hash != self.previous_hash):
                raise AssertionError('Old ciphertext or confirmation replaced or completed the active attempt')
            return time.monotonic() >= until

        self.wait('older candidate cannot replace the active key', unchanged, self.finish_command)

    def import_active_key_candidate(self) -> None:
        """Import the latest key and reject a completion queued for the previous installed key."""
        self.enter_candidate(self.candidate_key)
        rx      = self.window.receiver
        backend = rx.backend
        if backend is None or not rx._local_key_page._success_panel.isVisible() or self.previous_hash is None:
            raise AssertionError('Receiver did not import the current candidate')
        expected_hash = LKPKHash.from_local_key_protection_key(LocalKeyProtectionKey.from_base10(self.candidate_key))
        if backend.local_key_db.lkpk_hash != expected_hash:
            raise AssertionError('Receiver installed a key unrelated to the current protection key')
        if self.previous_code and rx._local_key_page._confirmation_code.text() == self.previous_code:
            raise AssertionError('Source reused a confirmation code from an earlier attempt')
        backend.queues.receiver_local_key_setup_done.put(self.previous_hash)
        until = time.monotonic() + 1.0

        def still_pending() -> bool:
            """Require the new imported key to remain unconfirmed after stale GUI events drain."""
            if (rx._stack.currentWidget() is not rx._local_key_page
                    or not rx._local_key_page._success_panel.isVisible()
                    or self.window.transmitter._stack.currentWidget() is not self.window.transmitter._local_key_page):
                raise AssertionError('A stale queued completion dismissed the new candidate setup')
            return time.monotonic() >= until

        self.wait('new import ignores the previous key completion', still_pending, self.finish_command)

    def confirm_active_key_candidate(self) -> None:
        """Enter the latest Receiver code and wait for both endpoints to leave setup."""
        rx    = self.window.receiver
        tx    = self.window.transmitter
        field = tx._local_key_page._confirmation_code
        QTest.mouseClick(field, Qt.MouseButton.LeftButton)
        QTest.keyClick(field, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(field, rx._local_key_page._confirmation_code.text())

        def completed() -> bool:
            """Require matching installed keys and completed Source and Receiver pages."""
            return (tx._stack.currentWidget() is tx._conversation_page
                    and rx._stack.currentWidget() is rx._conversation_page
                    and tx.backend is not None and rx.backend is not None
                    and tx.backend.local_key_db.lkpk_hash == rx.backend.local_key_db.lkpk_hash)

        def remember_installed_key() -> None:
            """Record only the expected hash so restart verification never stores a protection key."""
            expected = LKPKHash.from_local_key_protection_key(LocalKeyProtectionKey.from_base10(self.candidate_key))
            publish(self.file(self.side, 'installed_candidate'), {'hash': expected.lkpk_bytes.hex()})
            self.check_installed_key_candidate()

        self.wait('only the active candidate completes setup', completed, remember_installed_key)

    def check_installed_key_candidate(self) -> None:
        """Compare live and newly decrypted key databases with the candidate confirmed before restart."""
        expected = self.required_record(self.side, 'installed_candidate')['hash']
        tx       = self.window.transmitter
        rx       = self.window.receiver
        if tx._stack.currentWidget() is not tx._conversation_page or rx._stack.currentWidget() is not rx._conversation_page:
            raise AssertionError('The confirmed candidate did not restore both conversation pages')
        for backend in (tx.backend, rx.backend):
            if backend is None or backend.local_key_db.lkpk_hash.lkpk_bytes.hex() != expected:
                raise AssertionError('An endpoint restored the wrong local-key candidate')
            if LocalKeyDB(backend.master_key, backend.settings).lkpk_hash.lkpk_bytes.hex() != expected:
                raise AssertionError('The confirmed local-key candidate was not persisted')
        self.finish_command()
