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

from multiprocessing.queues import Queue
from typing import Callable
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton

from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.statics import CryptoVarLength, KeyLength, PublicKeyEncoding
from src.common.types_compound import RelayPacketQueueData
from src.common.utils.encoding import decode_bound_public_key, encode_bound_public_key
from src.gui.common.theme.colors import STATUS_ONLINE, TEXT_ERROR, TEXT_MUTED
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.relay.main_window.tabs.public_keys_tab import INCORRECT_KEY_MARK
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import MLKEM1024X448KeyExchangeDialog
from src.gui.transmitter.statics import PUBLIC_KEY_CHUNK_SIZE
from tests.end_to_end.common.e2e_settings import GUI_DETAILS_TIMEOUT_SECONDS
from tests.end_to_end.common.gui_input import commit_input_method_text, paste_text


# noinspection PyProtectedMember
class PublicKeyComparisonSteps:
    """Edit a real pending exchange and inspect feedback delivered through its Relay."""

    def __init__(self,
                 window : LocalTestMainWindow,
                 dialog : MLKEM1024X448KeyExchangeDialog,
                 ) -> None:
        """Capture the account-bound exchange whose draft the user will edit."""
        self.window = window
        self.dialog = dialog
        self.owner  = dialog._contact_address
        self.ours   = dialog._user_address

    @staticmethod
    def wait_for(description: str, ready: Callable[[], bool]) -> None:
        """Process live GUI events until the expected cross-component result arrives."""
        deadline = time.monotonic() + GUI_DETAILS_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if ready():
                return
            QTest.qWait(25)
        raise AssertionError(f'Timed out waiting for {description}')

    def check_feedback(self, expected: str) -> None:
        """Require Relay's current draft, encoding, selected card, and visible character feedback."""
        relay    = self.window.relay
        identity = (self.ours, self.owner)
        encoding = self.dialog._contact_public_key.encoding
        self.wait_for('Relay to show the current public-key draft',
                      lambda: relay._partial_public_key_by_address.get(identity, '') == expected
                      and relay._partial_public_key_encoding_by_address.get(identity) == encoding)
        page = relay._public_key_tabs.widget(relay._public_key_tab_index(identity))
        if page is None or relay._public_key_tabs.currentWidget() is not page:
            raise AssertionError('Editing a public key did not select its own Relay comparison card')
        raw = decode_bound_public_key(relay._public_key_by_address[identity], PublicKeyEncoding.BASE58,
                                      self.owner, self.ours)
        key    = encode_bound_public_key(raw, encoding, self.owner, self.ours)
        labels = relay._public_key_widgets_by_address[identity][3]
        if not expected:
            if any('color:' in label.text() or INCORRECT_KEY_MARK in label.text() for label in labels):
                raise AssertionError('Empty input left colored comparison feedback on Relay')
            return
        for index, char in enumerate(key):
            entered  = expected[index] if index < len(expected) else ' '
            color    = TEXT_MUTED if entered == ' ' else STATUS_ONLINE if entered == char else TEXT_ERROR
            mark     = INCORRECT_KEY_MARK if entered not in (' ', char) else ''
            fragment = f'<span style="color:{color};">{mark}{char}</span>'
            if fragment not in labels[index // PUBLIC_KEY_CHUNK_SIZE].text():
                raise AssertionError(f'Relay showed incorrect comparison feedback at public-key character {index + 1}')

    def paste(self, text: str) -> None:
        """Paste a whole key through the first normal input field."""
        QApplication.clipboard().setText(text)
        QTest.keyClick(self.dialog._contact_public_key._fields[0], Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)

    def reject_oversized_keys(self, key: str) -> None:
        """Keep the draft after rejecting incorrect paste lengths and overlong chunk edits."""
        raw    = decode_bound_public_key(key, PublicKeyEncoding.BASE58, self.owner, self.ours)
        base32 = encode_bound_public_key(raw, PublicKeyEncoding.BASE32, self.owner, self.ours)
        lkpk   = LocalKeyProtectionKey(b'K' * KeyLength.SYMMETRIC_KEY).to_base10()
        for encoded in (key, base32):
            if encoded == base32:
                self.menu_action('Switch to Base32')
                self.clear_key()
            for rejected in (encoded[:-1], encoded[:-2], lkpk):
                self.paste(rejected)
                self.check_rejected_key_edit('')
                if QApplication.clipboard().text() != rejected:
                    raise AssertionError('Rejecting a paste changed the clipboard')

            paste_text(self.dialog._contact_public_key._fields[0], encoded + encoded[-1])
            self.check_rejected_key_edit('')

            self.paste(encoded)
            self.check_feedback(encoded)
            field = self.dialog._contact_public_key._fields[-1]
            QTest.keyClick(field, Qt.Key.Key_End)
            QTest.keyClick(field, Qt.Key.Key_Backspace)
            draft = encoded[:-1]
            self.check_feedback(draft)

            self.paste(encoded)
            self.check_rejected_key_edit(draft, warning='Clear Public Key before pasting.')
            if QApplication.clipboard().text() != encoded:
                raise AssertionError('A blocked paste changed the clipboard')

            tail_length = len(encoded) % PUBLIC_KEY_CHUNK_SIZE
            field.selectAll()
            commit_input_method_text(field, encoded[-tail_length:] + encoded[-1])
            self.check_rejected_key_edit(draft)

            self.clear_key()
            self.paste(encoded)
            self.check_feedback(encoded)
            if QApplication.clipboard().text():
                raise AssertionError('The accepted key was left on the clipboard')

    def check_rejected_key_edit(self,
                                draft   : str,
                                *,
                                warning : str = 'Check the length, characters, and checksum of the public key.',
                                ) -> None:
        """Require the same key and Relay comparison after trying to accept a rejected edit."""
        dialog = self.dialog
        QTest.mouseClick(dialog._public_key_ok_button, Qt.MouseButton.LeftButton)
        if (dialog._contact_public_key.public_key_text() != draft or dialog._public_key_ok_button.isEnabled()
                or dialog._stack.currentWidget() is not dialog._public_key_page
                or dialog._status.text() != warning):
            raise AssertionError('A rejected public key edit changed the draft or advanced the exchange')
        self.check_feedback(draft)

    def menu_action(self, label: str) -> None:
        """Click an action in the public-key menu by its user-visible label."""
        QTest.mouseClick(self.dialog._public_key_menu_button, Qt.MouseButton.LeftButton)
        buttons = [button for button in self.dialog._public_key_menu.findChildren(QPushButton)
                   if button.text() == label]
        if len(buttons) != 1:
            raise AssertionError(f'Public-key menu did not offer {label}')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)

    def edit_early_chunks(self, key: str) -> None:
        """Show live feedback from the first keystroke and preserve later chunk positions."""
        fields = self.dialog._contact_public_key._fields
        QTest.mouseClick(fields[0], Qt.MouseButton.LeftButton)
        self.check_feedback('')
        QTest.keyClicks(fields[0], key[0])
        self.check_feedback(key[0])
        QTest.keyClicks(fields[0], key[1:7])
        QTest.keyClicks(fields[1], key[7:14])
        self.check_feedback(key[:14])
        QTest.keyClick(fields[0], Qt.Key.Key_Home)
        QTest.keyClick(fields[0], Qt.Key.Key_Delete)
        self.check_feedback(key[1:7] + ' ' + key[7:14])
        QTest.keyClick(fields[0], Qt.Key.Key_Home)
        QTest.keyClicks(fields[0], key[0])
        self.check_feedback(key[:14])
        QTest.keyClick(fields[0], Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        wrong = '1' if key[0] != '1' else '2'
        QTest.keyClicks(fields[0], wrong + key[1:7])
        self.check_feedback(wrong + key[1:14])
        for _ in range(8):
            QTest.keyClick(fields[0], Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
            QTest.keyClicks(fields[0], key[:7])
            QTest.keyClick(fields[0], Qt.Key.Key_Home)
            QTest.keyClick(fields[0], Qt.Key.Key_Delete)
            QTest.keyClicks(fields[0], key[0])
        # Settle the final correction independently of how intermediate edits were batched.
        QTest.keyClick(fields[0], Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClicks(fields[0], key[:7])
        self.check_feedback(key[:14])
        if self.dialog._public_key_ok_button.isEnabled():
            raise AssertionError('An incomplete public key enabled acceptance')
        self.clear_key()
        self.paste(key)
        self.check_feedback(key)
        self.menu_action('Switch to Base32')
        raw    = decode_bound_public_key(key, PublicKeyEncoding.BASE58, self.owner, self.ours)
        base32 = encode_bound_public_key(raw, PublicKeyEncoding.BASE32, self.owner, self.ours)
        if self.dialog._contact_public_key.public_key_text() != base32:
            raise AssertionError('Changing encoding changed the complete key material')
        self.check_feedback(base32)
        self.menu_action('Switch to Base58')
        self.check_feedback(key)
        field = self.dialog._contact_public_key._fields[-1]
        QTest.keyClick(field, Qt.Key.Key_End)
        QTest.keyClick(field, Qt.Key.Key_Backspace)
        self.check_feedback(key[:-1])
        self.menu_action('Switch to Base32')
        partial = self.dialog._contact_public_key.partial_public_key_text()
        if self.dialog._public_key_ok_button.isEnabled():
            raise AssertionError('Changing an incomplete key encoding enabled acceptance')
        self.check_feedback(partial)
        self.menu_action('Switch to Base58')
        self.clear_key()
        self.paste(key)
        self.check_feedback(key)

    def recover_lost_feedback(self, key: str) -> None:
        """Lose a draft update at the sender queue and repair the visible comparison using Sync."""
        field = self.dialog._contact_public_key._fields[0]
        QTest.mouseClick(field, Qt.MouseButton.LeftButton)
        self.check_feedback('')
        backend = self.window.transmitter.backend
        if backend is None:
            raise AssertionError('The pending exchange has no Source backend')
        # Drop outgoing draft IPC while retaining the real GUI edit and backend draft.
        queue: Queue[RelayPacketQueueData] = backend.queues.relay_packet
        with patch.object(queue, 'put') as dropped:
            QTest.keyClicks(field, key[:7])
            self.wait_for('the edited draft to reach the sender queue', lambda: dropped.call_count > 0)
        relay = self.window.relay
        if relay._partial_public_key_by_address.get((self.ours, self.owner), '') != '':
            raise AssertionError('The intentionally dropped draft unexpectedly reached Relay')
        self.menu_action('Sync')
        self.check_feedback(key[:7])
        self.clear_key()
        self.paste(key)
        self.check_feedback(key)

    def clear_key(self) -> None:
        """Clear the grid and Relay feedback through the public-key menu."""
        self.menu_action('Clear Public Key')
        popover = self.dialog._clear_public_key_popover.popover
        if popover is None:
            raise AssertionError('Clear Public Key did not ask for confirmation')
        buttons = [button for button in popover.findChildren(QPushButton) if button.text() == 'Clear']
        if len(buttons) != 1:
            raise AssertionError('Clear confirmation did not offer a Clear button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        self.check_feedback('')
        if self.dialog._contact_public_key.public_key_text() or self.dialog._public_key_ok_button.isEnabled():
            raise AssertionError('Clearing left a public key available for acceptance')

    def reject_invalid_keys(self, key: str) -> None:
        """Reject a checksum typo and checksum-valid low-order X448 keys before accepting the real peer."""
        wrong  = '1' if key[-1] != '1' else '2'
        raw    = decode_bound_public_key(key, PublicKeyEncoding.BASE58, self.owner, self.ours)
        before = self.dialog._contact_public_key.public_key_text()
        self.paste(key[:-1] + wrong)
        if self.dialog._contact_public_key.public_key_text() != before or not self.dialog._status.text():
            raise AssertionError('A malformed paste changed the draft or omitted its warning')
        invalid = []
        for coordinate in (0, 1):
            coordinate_bytes = coordinate.to_bytes(CryptoVarLength.X448_PUBLIC_KEY, 'little')
            low_order        = raw[:1] + coordinate_bytes + raw[1 + CryptoVarLength.X448_PUBLIC_KEY:]
            invalid.append(encode_bound_public_key(low_order, PublicKeyEncoding.BASE58, self.owner, self.ours))
        for text in invalid:
            self.paste(text)
            self.check_feedback(text)
            if (self.dialog._public_key_ok_button.isEnabled()
                    or self.dialog._stack.currentWidget() is not self.dialog._public_key_page
                    or not self.dialog._status.text()):
                raise AssertionError('An invalid public key advanced the exchange or omitted its error')
            QTest.mouseClick(self.dialog._public_key_ok_button, Qt.MouseButton.LeftButton)
            if self.dialog._stack.currentWidget() is not self.dialog._public_key_page:
                raise AssertionError('Clicking disabled OK accepted an invalid public key')
            self.clear_key()
        self.paste(key)
        self.check_feedback(key)

    def open_pending_contact(self, key: str) -> None:
        """Click the pending contact again and require its saved draft and Relay comparison."""
        tx   = self.window.transmitter._conversation_page
        view = tx.contacts_widget
        self.wait_for('the pending contact to return',
                      lambda: any(view.item(index).data(Qt.ItemDataRole.UserRole) == self.owner
                                  for index in range(view.count())))
        item = next(view.item(index) for index in range(view.count())
                    if view.item(index).data(Qt.ItemDataRole.UserRole) == self.owner)
        view.scrollToItem(item)
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualItemRect(item).center())
        self.wait_for('the pending key exchange to reopen',
                      lambda: tx.active_key_exchange_dialog is not None
                      and tx.active_key_exchange_dialog.isVisible())
        dialog = tx.active_key_exchange_dialog
        if not isinstance(dialog, MLKEM1024X448KeyExchangeDialog):
            raise AssertionError('The reopened exchange disappeared')
        self.dialog = dialog
        if self.dialog._contact_public_key.public_key_text() != key:
            raise AssertionError('Reopening the exchange lost its saved public-key draft')
        self.check_feedback(key)

    def reopen_after_switching(self, key: str) -> None:
        """Restore a saved draft after another contact/profile and reject callbacks from its old page."""
        self.paste(key)
        field = self.dialog._contact_public_key._fields[-1]
        QTest.keyClick(field, Qt.Key.Key_End)
        QTest.keyClick(field, Qt.Key.Key_Backspace)
        draft = key[:-1]
        self.check_feedback(draft)
        tx      = self.window.transmitter._conversation_page
        backend = tx.backend
        if backend is None:
            raise AssertionError('Source has no backend while switching profiles')
        view = tx.contacts_widget
        other_contacts = [view.item(index) for index in range(view.count())
                          if view.item(index).data(Qt.ItemDataRole.UserRole) != self.owner]
        if other_contacts:
            item = other_contacts[0]
            view.scrollToItem(item)
            QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=view.visualItemRect(item).center())
            self.wait_for('another contact to open', lambda: tx.selected_address != self.owner)
            before = dict(self.window.relay._partial_public_key_by_address)
            self.dialog._queue_current_partial_public_key()
            QTest.qWait(250)
            if self.window.relay._partial_public_key_by_address != before:
                raise AssertionError('An old exchange callback changed another contact comparison')
            self.open_pending_contact(draft)

        original = next(profile for profile in backend.list_profiles() if profile.active)
        other    = next(profile for profile in backend.list_profiles() if not profile.active)
        profiles = tx._profiles

        row = next(index for index in range(profiles.count())
                   if profiles.item(index).data(Qt.ItemDataRole.UserRole) == other.profile_pub_key)
        QTest.mouseClick(profiles.viewport(), Qt.MouseButton.LeftButton, pos=profiles.visualItemRect(profiles.item(row)).center())
        self.wait_for('another Source profile to open',
                      lambda: any(profile.active and profile.profile_pub_key == other.profile_pub_key
                                  for profile in backend.list_profiles()))
        before = dict(self.window.relay._partial_public_key_by_address)
        # Simulate an already queued callback from the page the user just left.
        self.dialog._queue_current_partial_public_key()
        QTest.qWait(250)
        if self.window.relay._partial_public_key_by_address != before:
            raise AssertionError('An old exchange callback changed another profile comparison')
        row = next(index for index in range(profiles.count())
                   if profiles.item(index).data(Qt.ItemDataRole.UserRole) == original.profile_pub_key)
        QTest.mouseClick(profiles.viewport(), Qt.MouseButton.LeftButton, pos=profiles.visualItemRect(profiles.item(row)).center())
        self.wait_for('the original Source profile to return',
                      lambda: any(profile.active and profile.profile_pub_key == original.profile_pub_key
                                  for profile in backend.list_profiles()))
        self.open_pending_contact(draft)
        QTest.keyClicks(self.dialog._contact_public_key._fields[-1], key[-1])
        self.check_feedback(key)
