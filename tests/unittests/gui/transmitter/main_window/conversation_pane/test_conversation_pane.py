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

from collections.abc import Callable
from typing import ClassVar
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QTextCursor, QContextMenuEvent, QGuiApplication, QPalette
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.gui.transmitter.main_window.conversation_pane.conversation_header import ConversationHeader
from src.gui.transmitter.main_window.conversation_pane.conversation_pane import ComposerResizeHandle, ConversationPane
from src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
from src.gui.transmitter.main_window.conversation_pane.message_composer import MessageComposer


class TestConversationPane(unittest.TestCase):
    """Keep real header, transcript and composer controls while isolating only owner actions."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for conversation layouts and real input."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Bind distinctly observed header/composer actions without invoking backend operations."""
        self.calls = [Mock() for _ in range(18)]

        self.pane = ConversationPane('#4f8cff',
                                    self.action_callback(0),
                                    self.action_callback(1),
                                    self.action_callback(2),
                                    self.action_callback(3),
                                    self.action_callback(4),
                                    self.action_callback(5),
                                    self.action_callback(6),
                                    self.action_callback(7),
                                    self.action_callback(8),
                                    self.action_callback(9),
                                    self.action_callback(10),
                                    self.action_callback(11),
                                    self.action_callback(12),
                                    self.action_callback(13),
                                    self.action_callback(14),
                                    self.action_callback(15),
                                    self.calls[16],
                                    self.calls[17])
        self.pane.resize(900, 650)
        self.pane.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy transcript and composer children with the pane."""
        self.pane.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def action_callback(self, index: int) -> Callable[[], None]:
        """Give Qt a real zero-argument owner action rather than a variadic mock signature."""
        def request_action() -> None:
            """Observe this exact constructor callback without changing the pane."""
            self.calls[index]()
        return request_action

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_widgets_are_owned_and_exposed_without_duplicate_controls(self) -> None:
        """The host and its public controls reference the same header/composer graph and default transcript."""
        self.assertEqual(self.pane.property('role'), 'panel')
        self.assertIsInstance(self.pane.header, ConversationHeader)
        self.assertIsInstance(self.pane.composer, MessageComposer)
        self.assertIsInstance(self.pane.messages, EphemeralMsgLog)
        self.assertIs(self.pane.messages_viewport, self.pane.messages.viewport())
        self.assertIs(self.pane.conversation_stack.currentWidget(), self.pane.messages)
        for name in ('conversation_title', 'conversation_meta', 'psk_disclaimer_go_back_button',
                     'psk_disclaimer_proceed_button', 'add_contact_cancel_button', 'add_contact_ok_button',
                     'group_cancel_button', 'group_submit_button', 'add_contact_help_button',
                     'key_exchange_ok_button', 'key_exchange_help_button', 'return_button',
                     'verification_button', 'traffic_masking_button'):
            with self.subTest(control=name):
                self.assertIs(getattr(self.pane, name), getattr(self.pane.header, name))
        for name in ('message_input', 'file_button', 'send_button'):
            self.assertIs(getattr(self.pane, name), getattr(self.pane.composer, name))
        for widget in (self.pane.header, self.pane.messages, self.pane.composer):
            self.assertTrue(self.pane.isAncestorOf(widget))
        for callback in self.calls:
            callback.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_separate_panes_keep_drafts_and_transcript_content_independent(self) -> None:
        """A second conversation cannot inherit the first pane's private draft or displayed history."""
        other_calls = [Mock() for _ in range(18)]
        other = ConversationPane('#e53b56', *other_calls)
        self.addCleanup(other.deleteLater)
        self.pane.message_input.setPlainText('first private draft')
        self.pane.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.pane.messages.setPlainText('first private transcript')
        self.assertEqual(other.message_input.toPlainText(), '')
        self.assertEqual(other.messages.toPlainText(), '')
        self.assertIsNot(other.embedded_workflow_header_actions, self.pane.embedded_workflow_header_actions)
        for callback in other_calls:
            callback.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_header_buttons_route_once_to_their_exact_owner_callbacks(self) -> None:
        """Creation, key exchange, return, verification and masking controls cannot invoke another feature's callback."""
        widgets = (self.pane.conversation_title, self.pane.psk_disclaimer_go_back_button,
                   self.pane.psk_disclaimer_proceed_button, self.pane.add_contact_cancel_button,
                   self.pane.add_contact_ok_button, self.pane.group_cancel_button, self.pane.group_submit_button,
                   self.pane.add_contact_help_button, self.pane.key_exchange_ok_button,
                   self.pane.key_exchange_help_button, self.pane.return_button,
                   self.pane.verification_button, self.pane.traffic_masking_button)
        for index, widget in enumerate(widgets):
            with self.subTest(action=index):
                for callback in self.calls:
                    callback.reset_mock()
                widget.setEnabled(True)
                widget.show()
                self.app.processEvents()
                QTest.mouseClick(widget, Qt.MouseButton.LeftButton, pos=widget.rect().center())
                self.calls[index].assert_called_once_with()
                for other_index, callback in enumerate(self.calls):
                    if other_index != index:
                        callback.assert_not_called()

    def test_composer_routes_normal_whisper_attachment_menu_and_edit_to_correct_owner(self) -> None:
        """Pane constructor forwarding must keep all five composer operations distinct."""
        self.pane.message_input.setPlainText('fixture draft')
        self.pane.message_input.moveCursor(QTextCursor.MoveOperation.End)
        self.calls[17].assert_called_once_with('fixture draft')
        self.pane.send_button.click()
        self.calls[13].assert_called_once_with()
        QTest.keyClick(self.pane.message_input, Qt.Key.Key_Return, Qt.KeyboardModifier.AltModifier)
        self.calls[14].assert_called_once_with()
        self.pane.file_button.click()
        self.calls[15].assert_called_once_with()
        point = QPoint(9, 8)
        QCoreApplication.sendEvent(self.pane.send_button, QContextMenuEvent(
            QContextMenuEvent.Reason.Mouse, point, self.pane.send_button.mapToGlobal(point)))
        self.calls[16].assert_called_once_with(point)
        self.assertEqual(self.pane.message_input.toPlainText(), 'fixture draft')
        for callback in self.calls[:13]:
            callback.assert_not_called()

    def test_resize_grip_shows_five_dots_on_hover_and_uses_highlight_while_dragging(self) -> None:
        """Show the divider's active theme colors only when hovered or grabbed."""
        handle = self.pane.composer_splitter.handle(1)
        assert isinstance(handle, ComposerResizeHandle)
        palette = handle.palette()
        palette.setColor(QPalette.ColorRole.Window, '#112233')
        palette.setColor(QPalette.ColorRole.WindowText, '#ff0000')
        palette.setColor(QPalette.ColorRole.Highlight, '#00ff00')
        handle.setPalette(palette)
        for hovered, grabbed, dragging in ((False, False, False), (True, False, False),
                                           (True, False, True), (False, True, True)):
            with self.subTest(hovered=hovered, grabbed=grabbed, dragging=dragging):
                buttons = Qt.MouseButton.LeftButton if dragging else Qt.MouseButton.NoButton
                with patch.object(QWidget, 'underMouse', return_value=hovered), \
                        patch.object(QWidget, 'mouseGrabber', return_value=handle if grabbed else None), \
                        patch.object(QGuiApplication, 'mouseButtons', return_value=buttons):
                    image = handle.grab().toImage()

                scale    = image.devicePixelRatio()
                expected = '#00ff00' if dragging else '#ff0000' if hovered else '#112233'
                for offset in range(-2, 3):
                    self.assertEqual(image.pixelColor(round((handle.width() / 2 + offset * 6) * scale),
                                                      round(handle.height() / 2 * scale)).name(), expected)
                self.assertEqual(image.pixelColor(0, 0).name(), '#112233')
