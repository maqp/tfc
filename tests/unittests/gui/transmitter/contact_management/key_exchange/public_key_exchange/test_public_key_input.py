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
import unittest

from typing import cast, ClassVar
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QClipboard, QContextMenuEvent, QValidator
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QMenu, QWidget

from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.statics import CryptoVarLength, KeyLength, PublicKeyEncoding
from src.common.utils.encoding import bound_public_key_encoded_length, decode_bound_public_key, encode_bound_public_key
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_input import PublicKeyChunkBox, PublicKeyChunkInput
from src.gui.transmitter.statics import PUBLIC_KEY_CHUNK_SIZE, PUBLIC_KEY_GRID_COLUMNS


class TestPublicKeyChunkInput(unittest.TestCase):
    """Keep real chunk input and account-bound key conversion without mocking cryptography."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application and clipboard for real paste/focus behavior."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prepare a grid with deliberately distinct ordered checksum accounts."""
        self.owner = QWidget()
        self.input = PublicKeyChunkInput()
        self.input.setParent(self.owner)
        self.input.set_checksum_addresses('a' * 56, 'b' * 56)
        self.key = (bytes(range(256)) * 7)[:CryptoVarLength.HYBRID_PUBLIC_KEY]
        self.encoded = encode_bound_public_key(self.key, bytes(PublicKeyEncoding.BASE32), 'a' * 56, 'b' * 56)

    def tearDown(self) -> None:
        """Destroy the grid and all deferred old fields with their owner."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_grid_uses_full_encoded_length_fixed_chunks_and_partial_tail(self) -> None:
        """Both encodings retain all key characters in the same four-column manual comparison grid."""
        self.assertEqual((PUBLIC_KEY_CHUNK_SIZE, PUBLIC_KEY_GRID_COLUMNS), (7, 4))
        for encoding in (bytes(PublicKeyEncoding.BASE32), bytes(PublicKeyEncoding.BASE58)):
            with self.subTest(encoding=encoding):
                self.input.set_encoding(encoding)
                self.assertEqual(self.input.encoding, encoding)
                length = bound_public_key_encoded_length(encoding)
                self.assertEqual(len(self.input._fields), (length + 6) // 7)
                self.assertTrue(all(isinstance(field, PublicKeyChunkBox) for field in self.input._fields))
                for field in self.input._fields[:-1]:
                    result = cast(tuple[QValidator.State, str, int], field.validator().validate('a' * 8, 0))
                    self.assertEqual(result[0], QValidator.State.Invalid)
                tail_result = cast(tuple[QValidator.State, str, int],
                                   self.input._fields[-1].validator().validate('a' * (length % 7 + 1), 0))
                self.assertEqual(tail_result[0], QValidator.State.Invalid)
                position = self.input._layout.getItemPosition(self.input._layout.indexOf(self.input._fields[4]))
                assert isinstance(position, tuple)
                self.assertEqual(position[:2], (3, 0))
                self.assertFalse(self.input.is_complete())

    def test_validation_feedback_applies_and_clears_for_every_real_chunk(self) -> None:
        """A validation verdict must style all current fields while preserving their key text."""
        self.input.set_public_key_text('abc2345')
        self.input.set_validation_color('#123456')
        self.assertTrue(all('color: #123456' in field.styleSheet() for field in self.input._fields))
        self.input.set_validation_color('#123456')
        self.assertTrue(all('color: #123456' in field.styleSheet() for field in self.input._fields))
        self.input.set_validation_color(None)
        self.assertTrue(all('color:' not in field.styleSheet() for field in self.input._fields))
        self.assertEqual(self.input.public_key_text(), 'abc2345')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_left_clicks_report_each_chunk_even_when_already_focused(self) -> None:
        """Report repeated left clicks through the grid without changing key text."""
        clicked = QSignalSpy(self.input.clicked)
        changed = QSignalSpy(self.input.text_changed)
        for encoding in (PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE58):
            with self.subTest(encoding=encoding):
                self.input.set_encoding(bytes(encoding))
                previous_clicks = clicked.count()
                previous_changes = changed.count()
                for index in (0, 0, 1):
                    QTest.mouseClick(self.input._fields[index], Qt.MouseButton.LeftButton)
                self.assertEqual(clicked.count(), previous_clicks + 3)
                self.assertEqual(changed.count(), previous_changes)
                self.assertEqual(self.input.public_key_text(), '')

    def test_non_left_click_does_not_report_key_selection(self) -> None:
        """Keep other mouse buttons from selecting a public key on Relay."""
        clicked = QSignalSpy(self.input.clicked)
        QTest.mouseClick(self.input._fields[0], Qt.MouseButton.MiddleButton)
        self.assertEqual(clicked.count(), 0)

    def test_silent_restore_filters_key_text_or_preserves_chunk_positions(self) -> None:
        """Cached partial input retains holes when requested, without mistaking restored text for a user notification."""
        changed = QSignalSpy(self.input.text_changed)
        self.input.set_public_key_text('AB! 23-z')
        self.assertEqual(self.input.public_key_text(), 'ab23z')
        self.assertEqual(changed.count(), 0)
        self.input.set_public_key_text('ABC    DEF', preserve_positions=True, emit_changed=True)
        self.assertEqual(self.input._fields[0].text(), 'abc')
        self.assertEqual(self.input._fields[1].text(), 'def')
        self.assertEqual(self.input.partial_public_key_text(), 'abc    def')
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), ['abc    def'])

    def test_real_paste_spreads_full_key_once_and_focus_reports_exact_field(self) -> None:
        """Clipboard paste fills the complete grid and the focus callback identifies the actual chunk for scrolling."""
        clipboard = self.app.clipboard()
        previous = clipboard.text()
        self.addCleanup(clipboard.setText, previous)
        self.owner.resize(700, 600)
        self.owner.show()
        self.input.show()
        self.app.processEvents()
        self.input.setFocus()
        changed, focused = QSignalSpy(self.input.text_changed), QSignalSpy(self.input.focused_chunk_changed)
        clipboard.setText(self.encoded)
        QTest.keyClick(self.input._fields[-1], Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(self.input.public_key_text(), self.encoded)
        self.assertTrue(self.input.is_complete())
        self.assertEqual(clipboard.text(), '')
        self.assertEqual(changed.count(), 1)
        self.input._fields[4].setFocus()
        self.app.processEvents()
        self.assertTrue(self.input._fields[4].hasFocus())
        self.assertIs(focused.at(focused.count() - 1)[0], self.input._fields[4])

    def test_base32_accepts_uppercase_typing_and_stores_lowercase(self) -> None:
        """Store manually entered ASCII letters in lowercase."""
        QTest.keyClicks(self.input._fields[0], 'ABC2345')
        self.assertEqual(self.input.public_key_text(), 'abc2345')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_invalid_paste_preserves_draft_without_emitting_change(self) -> None:
        """Reject out-of-range, invalid, and incorrectly bound text before replacing the draft."""
        changed  = QSignalSpy(self.input.text_changed)
        rejected = QSignalSpy(self.input.input_rejected)
        clipboard = self.app.clipboard()
        previous  = clipboard.text()
        self.addCleanup(clipboard.setText, previous)
        wrong_owner     = encode_bound_public_key(self.key, self.input.encoding, 'c' * 56, 'b' * 56)
        wrong_recipient = encode_bound_public_key(self.key, self.input.encoding, 'a' * 56, 'c' * 56)
        damaged         = ('b' if self.encoded[0] != 'b' else 'c') + self.encoded[1:]
        lkpk            = LocalKeyProtectionKey(b'K' * KeyLength.SYMMETRIC_KEY).to_base10()
        rejected_pastes = (self.encoded + 'a', self.encoded[:-2], damaged, wrong_owner, wrong_recipient, lkpk)
        for index, value in enumerate(rejected_pastes, 1):
            with self.subTest(index=index):
                clipboard.setText(value)
                QTest.keyClick(self.input._fields[-1], Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                self.assertEqual(rejected.count(), index)
                self.assertEqual(changed.count(), 0)
                self.assertEqual(self.input.public_key_text(), '')
                self.assertEqual(clipboard.text(), value)

    def test_paste_requires_exact_raw_length_in_both_encodings(self) -> None:
        """Reject whitespace and wrong lengths before decoding either format."""
        clipboard = self.app.clipboard()
        self.addCleanup(clipboard.setText, clipboard.text())
        for encoding in PublicKeyEncoding:
            with self.subTest(encoding=encoding):
                self.input.set_encoding(encoding)
                field          = self.input._fields[-1]
                rejected       = QSignalSpy(self.input.input_rejected)
                paste_requests = QSignalSpy(field.full_text_paste_requested)
                encoded        = encode_bound_public_key(self.key, encoding, 'a' * 56, 'b' * 56)

                with patch('src.common.utils.encoding.b32decode') as decode_base32, \
                        patch('src.common.utils.encoding.b58decode') as decode_base58:
                    for text in (encoded[:-1], encoded + '\n', encoded[:-1] + ' '):
                        clipboard.setText(text)
                        field.paste()
                        self.assertEqual(self.input.public_key_text(), '')
                        self.assertEqual(clipboard.text(), text)

                decode_base32.assert_not_called()
                decode_base58.assert_not_called()
                self.assertEqual(rejected.count(), 3)
                self.assertEqual(paste_requests.count(), 2)

                clipboard.setText(encoded)
                field.paste()
                self.assertEqual(self.input.public_key_text(), encoded)
                self.assertEqual(clipboard.text(), '')

                self.input.set_public_key_text(encoded + ' ', emit_changed=True)
                self.assertEqual(self.input.public_key_text(), encoded)
                self.assertEqual(rejected.count(), 4)
                self.input.set_public_key_text('')

    def test_base32_paste_rejects_uppercase_and_unicode(self) -> None:
        """Keep the grid and clipboard intact when pasted letters are outside the allowed alphabet."""
        clipboard = self.app.clipboard()
        self.addCleanup(clipboard.setText, clipboard.text())
        changed  = QSignalSpy(self.input.text_changed)
        rejected = QSignalSpy(self.input.input_rejected)
        self.assertIn('s', self.encoded)

        for text in (self.encoded.upper(), self.encoded.replace('s', 'ſ', 1)):
            clipboard.setText(text)
            self.input._fields[0].paste()
            self.assertEqual(clipboard.text(), text)
            self.assertEqual(self.input.public_key_text(), '')

        self.assertEqual(rejected.count(), 2)
        self.assertEqual(changed.count(), 0)

    def test_paste_into_an_empty_chunk_is_blocked_if_another_chunk_has_text(self) -> None:
        """Check the entire grid before accepting a complete pasted key."""
        clipboard = self.app.clipboard()
        self.addCleanup(clipboard.setText, clipboard.text())
        clipboard.setText(self.encoded)
        self.input.set_public_key_text('       abc', preserve_positions=True)
        blocked = QSignalSpy(self.input.paste_requires_empty_grid)
        changed = QSignalSpy(self.input.text_changed)

        self.input._fields[-1].paste()

        self.assertEqual(blocked.count(), 1)
        self.assertEqual(changed.count(), 0)
        self.assertEqual(self.input.partial_public_key_text(), '       abc')
        self.assertEqual(clipboard.text(), self.encoded)

    def test_middle_click_paste_uses_whole_grid_validation_and_clears_the_selection(self) -> None:
        """Accept only a complete key from the selection while the entire grid is empty."""
        clipboard = Mock(spec=QClipboard)
        clipboard.supportsSelection.return_value = True
        field    = self.input._fields[-1]
        rejected = QSignalSpy(self.input.input_rejected)
        blocked  = QSignalSpy(self.input.paste_requires_empty_grid)
        with patch(f'{PublicKeyChunkInput.__module__}.QApplication') as application:
            application.clipboard.return_value = clipboard
            for text in (self.encoded[:-1], self.encoded + '\n'):
                clipboard.text.return_value = text
                QTest.mouseClick(field, Qt.MouseButton.MiddleButton)
                self.assertEqual(self.input.public_key_text(), '')
            self.assertEqual(rejected.count(), 2)
            clipboard.clear.assert_not_called()

            clipboard.text.return_value = self.encoded
            QTest.mouseClick(field, Qt.MouseButton.MiddleButton)
            self.assertEqual(self.input.public_key_text(), self.encoded)
            clipboard.clear.assert_called_once_with(QClipboard.Mode.Selection)

            QTest.mouseClick(field, Qt.MouseButton.MiddleButton)
            self.assertEqual(blocked.count(), 1)
            self.assertEqual(clipboard.clear.call_count, 1)
            self.assertTrue(all(call.args == (QClipboard.Mode.Selection,) for call in clipboard.text.call_args_list))

            field.setReadOnly(True)
            QTest.mouseClick(field, Qt.MouseButton.MiddleButton)
            self.assertEqual(blocked.count(), 1)

    def test_context_menu_paste_fills_the_grid_from_a_middle_chunk(self) -> None:
        """Route the standard Paste action through the same whole-key check."""
        clipboard = self.app.clipboard()
        self.addCleanup(clipboard.setText, clipboard.text())
        clipboard.setText(self.encoded)
        field    = self.input._fields[4]
        position = field.rect().center()
        event    = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position, field.mapToGlobal(position))
        QCoreApplication.sendEvent(field, event)
        menu = self.app.activePopupWidget()
        assert isinstance(menu, QMenu)
        paste_action = next(action for action in menu.actions() if action.objectName() == 'edit-paste')

        paste_action.trigger()
        menu.close()

        self.assertEqual(self.input.public_key_text(), self.encoded)
        self.assertEqual(clipboard.text(), '')

    def test_successful_paste_preserves_text_copied_after_the_paste(self) -> None:
        """Preserve clipboard contents replaced by a listener when the pasted key is displayed."""
        clipboard = self.app.clipboard()
        self.addCleanup(clipboard.setText, clipboard.text())
        clipboard.setText(self.encoded)
        observed_clipboard: list[str] = []
        self.input.text_changed.connect(lambda _: observed_clipboard.append(clipboard.text()))
        self.input.text_changed.connect(lambda _: clipboard.setText('later copy'))
        self.input._fields[-1].paste()
        self.assertEqual(self.input.public_key_text(), self.encoded)
        self.assertEqual(observed_clipboard, [''])
        self.assertEqual(clipboard.text(), 'later copy')

    def test_paste_preserves_clipboard_content_that_changed_during_the_request(self) -> None:
        """Use the text captured by the paste request and preserve a later clipboard value."""
        clipboard = self.app.clipboard()
        self.addCleanup(clipboard.setText, clipboard.text())
        clipboard.setText('new copy')

        self.input._fields[-1].full_text_paste_requested.emit(self.encoded)

        self.assertEqual(self.input.public_key_text(), self.encoded)
        self.assertEqual(clipboard.text(), 'new copy')

    def test_complete_conversion_preserves_key_and_ordered_address_binding(self) -> None:
        """Switching encoding keeps the same key, while reversal of owner/recipient accounts still fails verification."""
        changed = QSignalSpy(self.input.text_changed)
        self.input.set_public_key_text(self.encoded)
        self.input.set_encoding(bytes(PublicKeyEncoding.BASE58))
        converted = self.input.public_key_text()
        self.assertTrue(self.input.is_complete())
        self.assertEqual(decode_bound_public_key(converted, bytes(PublicKeyEncoding.BASE58), 'a' * 56, 'b' * 56), self.key)
        with self.assertRaises(ValueError):
            decode_bound_public_key(converted, bytes(PublicKeyEncoding.BASE58), 'b' * 56, 'a' * 56)
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), [converted])
        self.input.set_encoding(bytes(PublicKeyEncoding.BASE58))
        self.assertEqual(changed.count(), 1)
        self.input.set_encoding(bytes(PublicKeyEncoding.BASE32))
        self.assertEqual(self.input.public_key_text(), self.encoded)
        self.assertEqual(changed.count(), 2)

    def test_empty_and_partial_conversion_emit_one_encoding_update(self) -> None:
        """Relay learns an encoding change even when no key survives; partial conversion must not invent a complete key."""
        changed = QSignalSpy(self.input.text_changed)
        self.input.set_encoding(bytes(PublicKeyEncoding.BASE58))
        self.assertEqual(changed.at(0), [''])
        self.assertEqual(changed.count(), 1)
        self.input.set_encoding(bytes(PublicKeyEncoding.BASE32))
        self.input.set_public_key_text(self.encoded[:80])
        self.input.set_encoding(bytes(PublicKeyEncoding.BASE58))
        self.assertTrue(self.input.public_key_text())
        self.assertFalse(self.input.is_complete())
        self.assertEqual(changed.count(), 3)
