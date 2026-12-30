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

from pathlib import Path
from typing import cast, ClassVar
from unittest.mock import Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QLabel, QPushButton, QWidget

from src.gui.common.widgets.buttons import ActionButton
from src.gui.relay.main_window.classify_file import ClassifyFilePopover, ClassifyFilePrompt


class TestClassifyFilePrompt(unittest.TestCase):
    """Protect token ownership and explicit approval of a selected file."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for asynchronous picker and confirmation signals."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build a visible owner and observe selections without opening native dialogs."""
        self.owner = QWidget()
        self.owner.resize(800, 600)
        self.anchor = QPushButton('Classify', self.owner)
        self.selected = Mock()
        self.prompt = ClassifyFilePrompt(self.owner, self.anchor, self.selected)
        boundary = patch.object(QFileDialog, 'open')
        self.open_dialog = boundary.start()
        self.addCleanup(boundary.stop)
        self.owner.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Destroy owned dialogs and retire their deferred callbacks."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select_file(self, token: bytes) -> ClassifyFilePopover:
        """Deliver a file-picker selection through its finished signal."""
        self.prompt.open(token)
        dialog = cast(QFileDialog, self.prompt.file_dialog)
        with patch.object(dialog, 'selectedFiles', return_value=['/tmp/<report>.txt']):
            dialog.finished.emit(QDialog.DialogCode.Accepted)
        self.assertIsNone(self.prompt.file_dialog)
        self.selected.assert_not_called()
        return cast(ClassifyFilePopover, self.prompt.popover)

    def test_picker_is_modeless_and_rejection_cancels_token(self) -> None:
        """Allow queue polling while selecting and cancel when the picker is dismissed."""
        self.prompt.open(b'first')
        dialog = cast(QFileDialog, self.prompt.file_dialog)
        self.open_dialog.assert_called_once_with()
        self.assertIs(dialog.parentWidget(), self.owner)
        self.assertEqual(dialog.fileMode(), QFileDialog.FileMode.ExistingFile)
        self.assertFalse(dialog.isModal())
        dialog.reject()
        self.selected.assert_called_once_with(b'first', None)
        self.assertIsNone(self.prompt.file_dialog)
        self.assertIsNone(self.prompt.popover)

    def test_accepted_picker_without_path_cancels_token(self) -> None:
        """Reject an empty accepted selection without asking for upload approval."""
        self.prompt.open(b'empty')
        dialog = cast(QFileDialog, self.prompt.file_dialog)
        with patch.object(dialog, 'selectedFiles', return_value=[]):
            dialog.finished.emit(QDialog.DialogCode.Accepted)
        self.selected.assert_called_once_with(b'empty', None)
        self.assertIsNone(self.prompt.popover)

    def test_yes_submits_exact_token_and_path_after_plain_text_confirmation(self) -> None:
        """Show only the basename as plain text and submit only after explicit approval."""
        popover = self.select_file(b'approved')
        label = popover.findChildren(QLabel)[0]
        self.assertEqual(label.text(), 'Are you sure you want to upload file <report>.txt to Destination Computer?')
        self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
        self.assertTrue(label.wordWrap())
        self.assertTrue(popover.isVisible())
        buttons = {button.text(): button for button in popover.findChildren(ActionButton)}
        self.assertTrue(buttons['No'].hasFocus())
        QTest.mouseClick(buttons['Yes'], Qt.MouseButton.LeftButton)
        self.selected.assert_called_once_with(b'approved', Path('/tmp/<report>.txt'))
        self.assertIsNone(self.prompt.popover)

    def test_no_and_window_close_cancel_once(self) -> None:
        """Cancel confirmation through either dismissal route without uploading a path."""
        for action in ('No', 'close'):
            with self.subTest(action=action):
                self.selected.reset_mock()
                popover = self.select_file(b'declined')
                if action == 'No':
                    button = next(button for button in popover.findChildren(ActionButton) if button.text() == 'No')
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                else:
                    popover.close()
                self.selected.assert_called_once_with(b'declined', None)
                self.assertIsNone(self.prompt.popover)

    def test_new_token_rejects_existing_picker(self) -> None:
        """Cancel an older picker before installing the replacement token's dialog."""
        self.prompt.open(b'old')
        old_dialog = self.prompt.file_dialog
        self.prompt.open(b'new')
        self.selected.assert_called_once_with(b'old', None)
        self.assertIsNot(self.prompt.file_dialog, old_dialog)
        cast(QFileDialog, self.prompt.file_dialog).reject()
        self.assertEqual(self.selected.call_args.args, (b'new', None))
        self.assertEqual(self.selected.call_count, 2)

    def test_new_token_rejects_existing_confirmation(self) -> None:
        """Cancel the older confirmation before opening a replacement picker."""
        popover = self.select_file(b'old')
        self.prompt.open(b'new')
        self.selected.assert_called_once_with(b'old', None)
        self.assertFalse(popover.isVisible())
        self.assertIsNone(self.prompt.popover)
        self.assertIsNotNone(self.prompt.file_dialog)

    def test_clear_without_popover_is_harmless(self) -> None:
        """Allow repeated cleanup after the confirmation has already been released."""
        self.prompt._clear_popover(QDialog.DialogCode.Rejected)
        self.assertIsNone(self.prompt.popover)
        self.selected.assert_not_called()
