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

from typing import Optional as O
from unittest.mock import Mock

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QLineEdit, QPushButton, QScrollArea, QWidget

from src.common.exceptions import SoftError
from src.common.statics import MAX_PASSWORD_INPUT_LENGTH
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.settings.settings_models import SettingChangePreview
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import (
    ActionAuthenticationPopover,
    ActionConfirmationPopover,
    position_action_authentication_popover,
)


class TestActionAuthentication(unittest.TestCase):
    """Exercise sensitive-action dialogs and their owner up to password verification."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for authentication controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Compose the actual Transmitter host and keep the verifier at the backend boundary."""
        self.window = TransmitterMainWindow()
        self.window.resize(900, 650)
        self.backend = Mock(spec=TransmitterBackend)
        self.window._backend = self.backend
        self.anchor = QPushButton('Sensitive action', self.window)
        self.anchor.setGeometry(790, 20, 90, 32)
        self.action = Mock()
        self.window.show()
        QApplication.processEvents()

    def tearDown(self) -> None:
        """Drain queued host work before deleting its owned surfaces."""
        QApplication.processEvents()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def open_authentication(self,
                            *,
                            blocked_widget : O[QWidget] = None,
                            rejected       : O[Mock]    = None,
                            ) -> ActionAuthenticationPopover:
        """Open a real password prompt with an explicitly captured action."""
        popover = self.window.open_action_authentication(
            owner=self.window, anchor=self.anchor, on_authenticated=self.action,
            arrow_edge='top', arrow_alignment='right', blocked_widget=blocked_widget, on_rejected=rejected)
        self.assertIsInstance(popover, ActionAuthenticationPopover)
        return popover

    def open_confirmation(self,
                          *,
                          blocked_widget : O[QWidget] = None,
                          rejected       : O[Mock]    = None,
                          ) -> ActionConfirmationPopover:
        """Open a real explicit confirmation without invoking its action."""
        return self.window.open_action_confirmation(
            owner=self.window, anchor=self.anchor, on_confirmed=self.action,
            title='Sensitive action', description='Confirm the pending operation', confirm_text='Continue',
            arrow_edge='top', arrow_alignment='right', blocked_widget=blocked_widget, on_rejected=rejected)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_password_preview_rows_render_literal_values_in_order_and_bound_scroll_height(self) -> None:
        """Names and old/new values remain paired without interpreting contact or group text as markup."""
        changes = (SettingChangePreview(name='<b>Alice</b>', previous='<i>old Alice</i>', new='<u>new Alice</u>'),
                   SettingChangePreview(name='Bob', previous='old Bob', new='new Bob'))
        popover = ActionAuthenticationPopover(self.window, arrow_edge='top', arrow_alignment='left',
                                               description='<b>Authenticate Alice</b>', changes=changes)
        self.assertEqual(popover.password_input.echoMode(), QLineEdit.EchoMode.Password)
        self.assertEqual(popover.password_input.placeholderText(), 'Current master password')
        self.assertEqual([label.text() for label in popover.change_names], [change.name for change in changes])
        self.assertEqual([label.text() for label in popover.previous_values], [change.previous for change in changes])
        self.assertEqual([label.text() for label in popover.new_values], [change.new for change in changes])
        for label in popover.change_names + popover.previous_values + popover.new_values:
            self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
        description = popover.findChild(QLabel, 'mutedLabel')
        self.assertIsInstance(description, QLabel)
        self.assertEqual(description.text(), '<b>Authenticate Alice</b>')
        self.assertEqual(description.textFormat(), Qt.TextFormat.PlainText)
        scroll = popover.findChild(QScrollArea)
        self.assertIsInstance(scroll, QScrollArea)
        self.assertLessEqual(scroll.height(), 180)
        self.assertTrue(popover.status_label.isHidden())
        popover.show_error('<b>Rejected</b>')
        self.assertEqual(popover.status_label.text(), '<b>Rejected</b>')
        self.assertEqual(popover.status_label.textFormat(), Qt.TextFormat.PlainText)

    def test_both_surfaces_anchor_each_arrow_alignment_to_nested_control(self) -> None:
        """All alignments and arrow edges retain the exact action control in global coordinates."""
        panel = QWidget(self.window)
        panel.setGeometry(30, 20, 820, 610)
        for alignment, anchor_x in (('left', 50), ('center', 370), ('right', 710)):
            for edge in ('top', 'bottom'):
                for confirmation in (False, True):
                    with self.subTest(alignment=alignment, edge=edge, confirmation=confirmation):
                        anchor = QPushButton('Action', panel)
                        anchor.setGeometry(anchor_x, 20 if edge == 'top' else 570, 70, 32)
                        if confirmation:
                            popover = ActionConfirmationPopover(self.window, title='<b>Action</b>',
                                                                 description='<i>Confirm</i>', confirm_text='Continue',
                                                                 arrow_edge=edge, arrow_alignment=alignment)
                            title = popover.findChild(QLabel, 'pageTitle')
                            self.assertIsInstance(title, QLabel)
                            self.assertEqual(title.textFormat(), Qt.TextFormat.PlainText)
                            self.assertEqual(title.text(), '<b>Action</b>')
                        else:
                            popover = ActionAuthenticationPopover(self.window, arrow_edge=edge, arrow_alignment=alignment)
                        position_action_authentication_popover(self.window, popover, anchor)
                        self.assertFalse(popover.isVisible())
                        popover.show()
                        position_action_authentication_popover(self.window, popover, anchor)
                        anchor_y = anchor.height() if edge == 'top' else 0
                        popover_y = 0 if edge == 'top' else popover.height()
                        self.assertEqual(popover.mapToGlobal(QPoint(popover._arrow_tip_x, popover_y)),
                                         anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor_y)))
                        popover.reject()
        self.anchor.move(0, 20)
        popover = self.open_authentication()
        self.assertEqual(popover.x(), 8)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Opening and Closing Popovers                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_direct_submission_preserves_empty_and_whitespace_passwords(self) -> None:
        """Both Enter and the button emit the exact password without accepting the prompt by themselves."""
        popover = ActionAuthenticationPopover(self.window, arrow_edge='top', arrow_alignment='right')
        popover.show()
        submitted, accepted = QSignalSpy(popover.submitted), QSignalSpy(popover.accepted)
        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        popover.password_input.setText('  secret password  ')
        QTest.keyClick(popover.password_input, Qt.Key.Key_Return)
        self.assertEqual(submitted.count(), 2)
        self.assertEqual(submitted.at(0), [''])
        self.assertEqual(submitted.at(1), ['  secret password  '])
        self.assertEqual(accepted.count(), 0)

    def test_oversized_password_never_reaches_backend_and_allows_retry(self) -> None:
        """Reject excessive credentials before verification or action execution."""
        popover = self.open_authentication()
        popover.password_input.setText('x' * (MAX_PASSWORD_INPUT_LENGTH + 1))
        popover.authenticate_button.click()
        self.backend.authenticate_master_password.assert_not_called()
        self.action.assert_not_called()
        self.assertEqual(popover.status_label.text(),
                         f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
        self.assertEqual(popover.password_input.selectedText(), 'x' * (MAX_PASSWORD_INPUT_LENGTH + 1))
        self.backend.authenticate_master_password.return_value = True
        popover.password_input.setText('x' * MAX_PASSWORD_INPUT_LENGTH)
        popover.authenticate_button.click()
        self.backend.authenticate_master_password.assert_called_once_with('x' * MAX_PASSWORD_INPUT_LENGTH)
        self.action.assert_called_once_with()

    def test_replacing_prompts_restores_blocked_controls_and_ignores_stale_signals(self) -> None:
        """Only the current prompt owns an action; delayed old signals cannot execute or clear its replacement."""
        blocked = QWidget(self.window)
        rejected = Mock()
        first = self.open_authentication(blocked_widget=blocked, rejected=rejected)
        self.assertFalse(blocked.isEnabled())
        second = self.open_authentication()
        self.assertTrue(blocked.isEnabled())
        rejected.assert_called_once_with()
        first.submitted.emit('late password')
        first.finished.emit(int(QDialog.DialogCode.Rejected))
        self.assertIs(self.window._action_authentication_popover, second)
        self.backend.authenticate_master_password.assert_not_called()
        self.action.assert_not_called()
        confirmation = self.open_confirmation(blocked_widget=blocked, rejected=rejected)
        self.assertIsNone(self.window._action_authentication_popover)
        self.assertFalse(blocked.isEnabled())
        replacement = self.open_confirmation()
        self.assertTrue(blocked.isEnabled())
        confirmation.confirm_requested.emit()
        confirmation.finished.emit(int(QDialog.DialogCode.Rejected))
        self.assertIs(self.window._action_confirmation_popover, replacement)
        third = self.open_authentication()
        self.assertIsNone(self.window._action_confirmation_popover)
        self.assertIs(self.window._action_authentication_popover, third)
        self.action.assert_not_called()
        self.assertEqual(rejected.call_count, 2)

    def test_cancellation_and_owner_dismissal_never_execute_actions(self) -> None:
        """Dismiss only prompts anchored to the closing owner or its children, without cancellation callbacks."""
        unrelated = QWidget(self.window)
        self.window.dismiss_action_authentication_for_owner(unrelated)
        for confirmation in (False, True):
            with self.subTest(confirmation=confirmation):
                rejected = Mock()
                popover = self.open_confirmation(rejected=rejected) if confirmation else self.open_authentication(rejected=rejected)
                self.window.dismiss_action_authentication_for_owner(unrelated)
                self.assertTrue(popover.isVisible())
                self.window.dismiss_action_authentication_for_owner(self.anchor)
                rejected.assert_not_called()
                self.assertIsNone(self.window._action_authentication_popover)
                self.assertIsNone(self.window._action_confirmation_popover)
                if confirmation:
                    self.open_confirmation(rejected=rejected)
                else:
                    self.open_authentication(rejected=rejected)
                self.window.dismiss_action_authentication_for_owner(self.window)
                rejected.assert_not_called()
                popover = self.open_confirmation(rejected=rejected) if confirmation else self.open_authentication(rejected=rejected)
                QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
                rejected.assert_called_once_with()
                self.action.assert_not_called()
        self.window.reposition_action_authentication_popover()
        self.window.reposition_action_confirmation_popover()

    def test_deleted_blocked_control_does_not_break_prompt_cleanup(self) -> None:
        """Closing a parent-owned action surface remains safe after its disabled child was deleted."""
        for confirmation in (False, True):
            with self.subTest(confirmation=confirmation):
                blocked = QWidget(self.window)
                popover = self.open_confirmation(blocked_widget=blocked) if confirmation else self.open_authentication(blocked_widget=blocked)
                blocked.deleteLater()
                QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
                popover.reject()
                self.assertIsNone(self.window._action_authentication_blocked_widget)
                self.assertIsNone(self.window._action_confirmation_blocked_widget)
                self.action.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_backend_verdict_and_retry_gate_exactly_one_captured_action(self) -> None:
        """A rejected password keeps the action blocked; success closes before executing it once."""
        blocked = QWidget(self.window)
        popover = self.open_authentication(blocked_widget=blocked)
        self.backend.authenticate_master_password.side_effect = [False, True]
        popover.password_input.setText('wrong')
        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        self.assertEqual(popover.status_label.text(), 'Invalid master password.')
        self.assertEqual(popover.password_input.selectedText(), 'wrong')
        self.assertFalse(blocked.isEnabled())
        self.action.assert_not_called()

        def observe_completed_action() -> None:
            """Observe that authentication ownership and input blocking end before the action runs."""
            self.assertIsNone(self.window._action_authentication_popover)
            self.assertTrue(blocked.isEnabled())

        self.action.side_effect = observe_completed_action
        popover.password_input.setText(' correct ')
        QTest.keyClick(popover.password_input, Qt.Key.Key_Return)
        self.assertEqual(self.backend.authenticate_master_password.call_count, 2)
        self.backend.authenticate_master_password.assert_called_with(' correct ')
        self.action.assert_called_once_with()
        popover.submitted.emit('duplicate')
        self.assertEqual(self.backend.authenticate_master_password.call_count, 2)
        self.action.assert_called_once_with()

    def test_authentication_captures_original_backend_even_if_host_session_changes(self) -> None:
        """A pending password prompt never authenticates against a subsequently attached backend."""
        other_backend = Mock(spec=TransmitterBackend)
        self.backend.authenticate_master_password.return_value = True
        popover = self.open_authentication()
        self.window._backend = other_backend
        QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
        self.backend.authenticate_master_password.assert_called_once_with('')
        other_backend.authenticate_master_password.assert_not_called()
        self.action.assert_called_once_with()
        self.window._backend = None
        self.assertIsNone(self.window.open_action_authentication(
            owner=self.window, anchor=self.anchor, on_authenticated=self.action, arrow_edge='top', arrow_alignment='right'))

    def test_realistic_verifier_failures_remain_editable_without_executing_action(self) -> None:
        """Report recoverable authentication errors and retain the selected password for retry."""
        for error in (RuntimeError('verifier unavailable'), SoftError('authentication unavailable')):
            with self.subTest(error=type(error)):
                popover = self.open_authentication()
                self.backend.authenticate_master_password.side_effect = error
                popover.password_input.setText('private password')
                QTest.mouseClick(popover.authenticate_button, Qt.MouseButton.LeftButton)
                self.assertEqual(popover.status_label.text(), str(error))
                self.assertEqual(popover.password_input.selectedText(), 'private password')
                self.assertTrue(popover.isVisible())
                self.action.assert_not_called()
                popover.reject()

    def test_explicit_confirmation_closes_and_unblocks_before_exactly_one_action(self) -> None:
        """The non-password policy still requires the confirm button and does not invoke authentication."""
        blocked = QWidget(self.window)
        popover = self.open_confirmation(blocked_widget=blocked)
        self.assertFalse(blocked.isEnabled())
        self.action.assert_not_called()
        QTest.mouseClick(popover.confirm_button, Qt.MouseButton.LeftButton)
        self.action.assert_called_once_with()
        self.assertTrue(blocked.isEnabled())
        self.assertIsNone(self.window._action_confirmation_popover)
        popover.confirm_requested.emit()
        self.action.assert_called_once_with()
        self.backend.authenticate_master_password.assert_not_called()


if __name__ == '__main__':
    unittest.main()
