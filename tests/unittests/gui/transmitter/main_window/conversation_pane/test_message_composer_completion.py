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

import unittest

from dataclasses import replace
from datetime import datetime
from typing import cast
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from PySide6.QtCore import QCoreApplication, QEvent, QModelIndex, QPoint, QPointF, Qt
from PySide6.QtGui import QTextCursor, QFocusEvent, QKeyEvent, QMouseEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QAbstractItemView, QApplication, QCompleter

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.group_id import GroupID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FileReceptionMode, PayloadType
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.statics import DEFAULT_MESSAGE_TEXT_CONTRAST, TM_CANCEL_LINK_PREFIX
from tests.factories import create_contact, nick_to_profile_pub_key


class TestComposerCompletion(unittest.TestCase):
    """Drive completion and transcript events on the actual composed Transmitter window."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for native completion models and event filtering."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a live composer with real contact/group snapshots."""
        self.window = TransmitterMainWindow()
        self.window.resize(1000, 700)
        self.window.show()
        self.alice = replace(contact_display_from_contact(create_contact()), file_reception=FileReceptionMode.REJECT_AUTOMATICALLY)
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.friends = GroupDisplay('Friends', GroupID(b'abcd').hr_value,
                                    (self.alice.address, self.bob.address), True, False)
        self.window._contacts_by_address.update({self.alice.address: self.alice})
        self.window._groups_by_id.update({self.friends.group_id: self.friends})
        self.window.set_selected_recipient(self.alice.address)
        self.window.message_input.setEnabled(True)
        self.window.message_input.setFocus()
        self.window.refresh_message_completions()
        self.popup = cast(QAbstractItemView, self.window.message_completer.popup())
        self.app.processEvents()

    def tearDown(self) -> None:
        """Drain pending transcript scrolls before deleting their viewport."""
        self.popup.hide()
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def link_position(self, anchor: str) -> QPoint:
        """Locate a real rendered link inside the transcript viewport."""
        self.window.message_view.setHtml(f'<p><a href="{anchor}">Cancel</a></p>')
        self.app.processEvents()
        cursor = self.window.message_view.document().find('Cancel')
        self.assertFalse(cursor.isNull())
        cursor.setPosition(cursor.selectionStart() + 2)
        point = self.window.message_view.cursorRect(cursor).center()
        self.assertEqual(self.window.message_view.anchorAt(point), anchor)
        return point

    def mouse_event(self,
                    kind     : QEvent.Type,
                    position : QPoint,
                    button   : Qt.MouseButton = Qt.MouseButton.NoButton,
                    ) -> QMouseEvent:
        """Create a native mouse event in the transcript's coordinate system."""
        local = QPointF(position)
        global_position = QPointF(self.window.messages_viewport.mapToGlobal(position))
        return QMouseEvent(kind, local, global_position, button, button, Qt.KeyboardModifier.NoModifier)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Completion vocabulary and scope                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_command_vocabulary_excludes_recipients_until_exact_command_space(self) -> None:
        """Keep command and recipient lists distinct and offer only useful setting changes."""
        commands = self.window.message_completion_model.stringList()
        for command in ('/msg ', '/rm ', '/rmlogs ', '//', '/passwd tx', '/passwd rx'):
            self.assertIn(command, commands)
        for recipient in (f'Alice ({self.alice.address})',
                          f'{self.alice.address[:5]} (Alice, {self.alice.address})',
                          f'Friends (group {self.friends.group_id})'):
            self.assertNotIn(f'/msg {recipient} ', commands)
            self.assertNotIn(f'/rm {recipient}', commands)
            self.assertNotIn(f'/rmlogs {recipient}', commands)
        self.assertNotIn('/psk', commands)
        for offered in ('/logging off', '/logging off all', '/store on', '/store on all',
                        '/notify off', '/notify on all', '/notify off all'):
            self.assertIn(offered, commands)
        for redundant in ('/logging on', '/logging on all', '/store off', '/store off all', '/notify on'):
            self.assertNotIn(redundant, commands)

    def test_recipient_contexts_preserve_exact_suffixes_and_do_not_reset_same_context(self) -> None:
        """Require the trailing space and retain full recipient text for message and destructive commands."""
        recipients = (f'Alice ({self.alice.address})',
                      f'{self.alice.address[:5]} (Alice, {self.alice.address})',
                      f'Friends (group {self.friends.group_id})')
        for command, suffix in (('/msg', ' '), ('/rm', ''), ('/rmlogs', '')):
            with self.subTest(command=command):
                self.window.message_input.setPlainText(command)
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                self.assertIn(command + ' ', self.window.message_completion_model.stringList())
                self.window.message_input.setPlainText(command + ' ')
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                self.assertEqual(self.window.message_completion_model.stringList(),
                                 [f'{command} {recipient}{suffix}' for recipient in recipients])
                resets = QSignalSpy(self.window.message_completion_model.modelReset)
                self.window.update_message_completion_context(command + ' A')
                self.assertEqual(resets.count(), 0)
                self.assertEqual(self.window.message_completer.completionPrefix(), command + ' A')

    def test_ambiguous_prefixes_are_omitted_and_names_sort_before_groups(self) -> None:
        """A five-character shortcut must identify one account, regardless of insertion order."""
        first_key = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(b'a' * 31 + b'b'))
        second_key = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(b'a' * 31 + b'c'))
        first = replace(self.alice, nick='zebra', address=first_key.onion_address)
        second = replace(self.bob, nick='alpha', address=second_key.onion_address)
        self.assertEqual(first.address[:5], second.address[:5])
        self.window._contacts_by_address.clear()
        self.window._contacts_by_address.update({first.address: first, second.address: second})
        self.window.refresh_message_completions()
        self.window.message_input.setPlainText('/msg ')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.assertEqual(self.window.message_completion_model.stringList(),
                         [f'/msg alpha ({second.address}) ',
                          f'/msg zebra ({first.address}) ',
                          f'/msg Friends (group {self.friends.group_id}) '])
        self.window.message_input.setPlainText('/rm ')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.assertFalse(any(completion.startswith(f'/rm {first.address[:5]} (')
                             for completion in self.window.message_completion_model.stringList()))

    def test_empty_and_uniform_policy_snapshots_offer_only_actual_changes(self) -> None:
        """Do not invent individual policies without a selected contact or bulk policies without recipients."""
        self.window.set_selected_recipient(None)
        self.window._contacts_by_address.clear()
        self.window._groups_by_id.clear()
        self.window.refresh_message_completions()
        empty = self.window.message_completion_model.stringList()
        for command in ('logging', 'store', 'notify'):
            for state in ('on', 'off'):
                self.assertNotIn(f'/{command} {state}', empty)
                self.assertNotIn(f'/{command} {state} all', empty)
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                mode = FileReceptionMode.ACCEPT_AUTOMATICALLY if enabled else FileReceptionMode.REJECT_AUTOMATICALLY
                contact = replace(self.alice, log_messages=enabled, file_reception=mode, notifications=enabled)
                self.window._contacts_by_address.update({contact.address: contact})
                self.window.refresh_message_completions()
                commands = self.window.message_completion_model.stringList()
                self.assertIn('/store manual all', commands)
                useful, redundant = ('off', 'on') if enabled else ('on', 'off')
                for command in ('logging', 'store', 'notify'):
                    self.assertIn(f'/{command} {useful} all', commands)
                    self.assertNotIn(f'/{command} {redundant} all', commands)
                    self.assertNotIn(f'/{command} {useful}', commands)
                self.window.set_selected_recipient(contact.address)
                self.window.refresh_message_completions()
                for command in ('logging', 'store', 'notify'):
                    self.assertIn(f'/{command} {useful}', self.window.message_completion_model.stringList())
                self.window.set_selected_recipient(None)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Completion interaction and insertion             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_enter_in_input_or_popup_inserts_highlight_without_submitting(self) -> None:
        """Return and keypad Enter consume completion once without emitting a message request."""
        returned = QSignalSpy(self.window.message_input.returnPressed)
        for in_popup, key in ((False, Qt.Key.Key_Return), (True, Qt.Key.Key_Enter)):
            with self.subTest(popup=in_popup, key=key):
                self.window.message_input.setPlainText('/msg ')
                self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
                self.window.message_completer.complete()
                self.app.processEvents()
                index = self.window.message_completer.completionModel().index(1, 0)
                self.popup.setCurrentIndex(index)
                label    = f'/msg {self.alice.address[:5]} (Alice, {self.alice.address}) '
                expected = f'/msg {self.alice.address} '
                self.assertEqual(self.window._current_message_completion(), label)
                watched = self.popup if in_popup else self.window.message_input
                QTest.keyClick(watched, key)
                self.assertEqual(self.window.message_input.toPlainText(), expected)
                self.assertEqual(self.window.message_input.textCursor().position(), len(expected))
                self.assertFalse(self.popup.isVisible())
                self.assertEqual(returned.count(), 0)

    def test_current_completion_uses_qt_fallback_and_empty_model_returns_empty(self) -> None:
        """Use Qt's current completion when its popup has no highlighted index."""
        self.window.message_input.setPlainText('/msg ')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.popup.setCurrentIndex(QModelIndex())
        self.assertEqual(self.window._current_message_completion(), f'/msg {self.alice.address} ')
        self.window.message_input.setPlainText('/msg unknown')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.popup.setCurrentIndex(QModelIndex())
        self.assertEqual(self.window._current_message_completion(), '')
        self.popup.show()
        event = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier)
        self.assertFalse(self.window.eventFilter(self.window.message_input, event))
        self.popup.hide()

    def test_highlight_of_complete_prefix_returns_visible_row(self) -> None:
        """Read the visible row when highlighting does not change the already complete input."""
        completion = f'/msg Alice ({self.alice.address}) '
        self.window.message_input.setPlainText(completion)
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.message_completer.complete()
        self.popup.setCurrentIndex(self.window.message_completer.completionModel().index(0, 0))
        self.assertTrue(self.popup.currentIndex().isValid())
        self.assertEqual(self.window._current_message_completion(), completion)

    def test_completed_recipient_and_unfocused_input_do_not_reopen_popup(self) -> None:
        """Avoid reopening completion over a fully inserted recipient or another focused control."""
        completion = f'/msg {self.alice.address} '
        self.window.message_input.setPlainText(completion)
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.popup.hide()
        self.window.update_message_completion_context(completion)
        self.assertFalse(self.popup.isVisible())
        self.window.message_input.clearFocus()
        self.assertFalse(self.window.message_input.hasFocus())
        self.window.update_message_completion_context('/msg A')
        self.assertFalse(self.popup.isVisible())
        self.assertEqual(self.window.message_completer.completionPrefix(), '/msg A')

    def test_other_keys_and_events_follow_native_qt_handling(self) -> None:
        """Filter only completion submission keys, retaining normal navigation and unrelated events."""
        self.window.message_input.setPlainText('/msg ')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.message_completer.complete()
        self.popup.show()
        for watched, event in ((self.window.message_input, QFocusEvent(QEvent.Type.FocusIn)),
                               (self.window.send_button, QEvent(QEvent.Type.User)),
                               (self.window.message_input,
                                QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Down, Qt.KeyboardModifier.NoModifier))):
            with self.subTest(event=event.type()):
                self.assertFalse(self.window.eventFilter(watched, event))
        self.popup.hide()
        event = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier)
        self.assertFalse(self.window.eventFilter(self.window.message_input, event))

    def test_qt_popup_teardown_failure_falls_back_to_native_event_filter(self) -> None:
        """A deleted native completer cannot raise through the Qt callback boundary."""
        with patch.object(cast(QCompleter, self.window.message_completer), 'popup',
                          side_effect=RuntimeError('Deleted Qt object')):
            self.assertFalse(self.window.eventFilter(self.window.message_input, QEvent(QEvent.Type.User)))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Transcript controls and backend                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rendered_cancel_link_hover_leave_and_button_choice(self) -> None:
        """Expose the cancel affordance while requiring a primary-button click to request cancellation."""
        anchor = TM_CANCEL_LINK_PREFIX + 'message:batch-1'
        point = self.link_position(anchor)
        viewport = self.window.messages_viewport
        move = self.mouse_event(QEvent.Type.MouseMove, point)
        self.assertFalse(self.window.eventFilter(viewport, move))
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        self.assertFalse(self.window.eventFilter(viewport, QEvent(QEvent.Type.Leave)))
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.ArrowCursor)
        self.assertFalse(self.window.eventFilter(viewport, QFocusEvent(QEvent.Type.FocusIn)))
        self.assertFalse(self.window.eventFilter(viewport,
                                               self.mouse_event(QEvent.Type.MouseButtonRelease, point,
                                                                Qt.MouseButton.RightButton)))
        release = self.mouse_event(QEvent.Type.MouseButtonRelease, point, Qt.MouseButton.LeftButton)
        self.assertTrue(self.window.eventFilter(viewport, release))
        self.assertTrue(release.isAccepted())
        self.assertEqual(self.window.status_text, 'Traffic-masked payload is no longer cancelable.')
        empty_point = QPoint(viewport.width() - 4, viewport.height() - 4)
        self.assertFalse(self.window.eventFilter(viewport, self.mouse_event(QEvent.Type.MouseMove, empty_point)))
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.ArrowCursor)
        self.assertFalse(self.window.eventFilter(viewport,
                                               self.mouse_event(QEvent.Type.MouseButtonRelease, empty_point,
                                                                Qt.MouseButton.LeftButton)))

    def test_ordinary_link_and_native_anchor_lookup_failure_do_not_cancel(self) -> None:
        """Pass unrelated links through and tolerate Qt viewport teardown during hit testing."""
        point = self.link_position('https://example.test/')
        viewport = self.window.messages_viewport
        self.assertFalse(self.window.eventFilter(viewport,
                                               self.mouse_event(QEvent.Type.MouseButtonRelease, point,
                                                                Qt.MouseButton.LeftButton)))
        with patch('PySide6.QtWidgets.QTextEdit.anchorAt', side_effect=RuntimeError('Deleted Qt object')):
            self.assertFalse(self.window.eventFilter(viewport, self.mouse_event(QEvent.Type.MouseMove, point)))

    def test_cancel_backend_failures_render_literal_status_without_escaping_qt(self) -> None:
        """Retain the cancelable history row when the backend cannot confirm cancellation."""
        backend = Mock(spec=TransmitterBackend)
        backend.settings.message_text_contrast = DEFAULT_MESSAGE_TEXT_CONTRAST
        backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
        self.window._backend = cast(TransmitterBackend, backend)
        row = MessageHistoryDisplay(datetime(2026, 10, 2, 12), 'You', 'Queued', False,
                                    cancel_batch_id='batch-1', cancel_kind=PayloadType.MESSAGE, is_from_user=True)
        self.window.append_message_history(self.alice.address, row)
        anchor = TM_CANCEL_LINK_PREFIX + 'message:batch-1'
        point = self.link_position(anchor)
        for error in (OSError('<b>Unavailable</b>'), RuntimeError('Queue closed'), SoftError('Busy'),
                      ValidationError('Invalid batch'), ValueError('Rejected batch')):
            with self.subTest(error=type(error).__name__):
                backend.cancel_traffic_masked_batch.side_effect = error
                event = self.mouse_event(QEvent.Type.MouseButtonRelease, point, Qt.MouseButton.LeftButton)
                self.assertTrue(self.window.eventFilter(self.window.messages_viewport, event))
                self.assertTrue(event.isAccepted())
                self.assertEqual(self.window.status_text, str(error))
                backend.cancel_traffic_masked_batch.assert_called_with('batch-1', PayloadType.MESSAGE)
                self.assertIs(self.window._message_history_by_uid[self.window.message_history_uid(self.alice.address)][0], row)

    def test_forwarded_text_hides_completion_popup_and_resets_context(self) -> None:
        """Suppress command suggestions while composing forwarded slash text."""
        self.window.message_input.setPlainText('/msg ')
        self.window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.window.update_message_completion_context('/msg ')
        self.window.message_completer.complete()
        self.window.message_input.set_forwarded_text('/help')
        self.window.update_message_completion_context('/help')
        self.assertEqual(self.window.message_completion_model.stringList(), [])
        self.assertFalse(self.popup.isVisible())
        self.assertIsNone(self.window._message_completion_context)


if __name__ == '__main__':
    unittest.main()
