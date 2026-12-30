"""Test Receiver PSK password prompts, explicit import requests and warning documents.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import tempfile
import unittest

from pathlib import Path
from typing import cast
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialogButtonBox, QLabel, QLineEdit, QPushButton, QTextBrowser, QWidget

from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_MUTED
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange import psk_import_dialogs
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_dialogs import (
    PSKImportPasswordPopover,
    PSKImportWarningDialog,
)


class TestPSKImportDialogs(unittest.TestCase):
    """Deliver real clicks/keyboard events and read actual local Markdown files."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for real widget focus and dialog outcomes."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Own every surface and isolate warning documents in a temporary directory."""
        self.parent = QWidget()
        self.parent.resize(800, 600)
        self.parent.show()
        self.surfaces = []
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.warning_path = Path(directory.name) / 'warning.md'
        patcher = patch.multiple(psk_import_dialogs, PSK_IMPORT_WARNING_PATH=self.warning_path)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        """Flush deferred popover deletion while its owner still exists."""
        for surface in self.surfaces:
            surface.close()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.parent.close()
        self.parent.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def password_popover(self, name='Alice', path='/media/contact.psk') -> PSKImportPasswordPopover:
        """Show a real popover without installing any backend result handler."""
        popover = PSKImportPasswordPopover(self.parent, name, path)
        self.surfaces.append(popover)
        popover.show()
        popover.activateWindow()
        self.app.processEvents()
        return popover

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_contact_and_status_are_plain_text_and_password_is_masked(self) -> None:
        """Untrusted contact markup cannot masquerade as formatted trust/status information."""
        name = '<b>Alice & Bob</b>'
        popover = self.password_popover(name, '/media/PSK & ☃.psk')
        contact = next(label for label in popover.findChildren(QLabel) if label.text() == name)
        self.assertEqual(contact.textFormat(), Qt.TextFormat.PlainText)
        password = cast(QLineEdit, popover.findChild(QLineEdit, 'pskImportPasswordInput'))
        self.assertEqual(password.echoMode(), QLineEdit.EchoMode.Password)
        self.assertEqual(password.placeholderText(), 'PSK password')
        self.assertEqual(popover.password, '')
        self.assertEqual(popover.file_path, '/media/PSK & ☃.psk')
        status = cast(QLabel, popover.findChild(QLabel, 'pskImportStatus'))
        popover.set_status('<a href="file:///tmp/key">Invalid & unsafe</a>', TEXT_CAUTION)
        self.assertEqual(status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(status.text(), '<a href="file:///tmp/key">Invalid & unsafe</a>')
        self.assertIn(f'color: {TEXT_CAUTION};', status.styleSheet())
        popover.set_status('Enter the PSK password.')
        self.assertEqual(status.text(), 'Enter the PSK password.')
        self.assertIn(f'color: {TEXT_MUTED};', status.styleSheet())

    def test_warning_renders_actual_markdown_read_only_with_mouse_links_and_selection(self) -> None:
        """The security warning stays readable and allows deliberate link navigation without editing."""
        self.warning_path.write_text('  # PSK Import Warning\n\nKeep the **secret** safe.\n\n[Guide](https://example.org/guide)\n  ',
                                     encoding='utf-8')
        dialog = PSKImportWarningDialog(self.parent)
        self.surfaces.append(dialog)
        browser = cast(QTextBrowser, dialog.findChild(QTextBrowser, 'pskImportWarningText'))
        self.assertEqual(dialog.windowTitle(), 'PSK Import Warning')
        self.assertGreaterEqual(dialog.minimumWidth(), 620)
        self.assertGreaterEqual(dialog.minimumHeight(), 460)
        self.assertTrue(browser.isReadOnly())
        self.assertTrue(browser.openExternalLinks())
        self.assertEqual(browser.textInteractionFlags(), Qt.TextInteractionFlag(
            Qt.TextInteractionFlag.TextSelectableByMouse.value | Qt.TextInteractionFlag.LinksAccessibleByMouse.value))
        self.assertIn('Keep the secret safe.', browser.toPlainText())
        self.assertIn('https://example.org/guide', browser.toHtml())
        self.assertEqual(browser.document().documentMargin(), 16)
        self.assertIn('blockquote', browser.document().defaultStyleSheet())
        self.assertEqual(browser.document().find('PSK Import Warning').charFormat().foreground().color().name(), TEXT_CAUTION)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_password_blocks_import_and_keeps_popover_open_for_correction(self) -> None:
        """Click and Return cannot request backend decryption until a password exists."""
        popover = self.password_popover()
        requested = QSignalSpy(popover.import_requested)
        finished = QSignalSpy(popover.finished)
        password = cast(QLineEdit, popover.findChild(QLineEdit, 'pskImportPasswordInput'))
        ok = next(button for button in popover.findChildren(QPushButton) if button.text() == 'OK')
        QTest.mouseClick(ok, Qt.MouseButton.LeftButton)
        QTest.keyClick(password, Qt.Key.Key_Return)
        self.assertEqual(requested.count(), 0)
        self.assertEqual(finished.count(), 0)
        self.assertEqual(cast(QLabel, popover.findChild(QLabel, 'pskImportStatus')).text(), 'Enter the PSK password.')
        self.assertTrue(password.hasFocus())
        self.assertTrue(popover.isVisible())

    def test_button_and_return_request_one_import_each_without_automatic_acceptance(self) -> None:
        """Submission preserves password whitespace and leaves completion to the authenticated backend result."""
        popover = self.password_popover()
        password = cast(QLineEdit, popover.findChild(QLineEdit, 'pskImportPasswordInput'))
        requested = QSignalSpy(popover.import_requested)
        accepted = QSignalSpy(popover.accepted)
        finished = QSignalSpy(popover.finished)
        QTest.keyClicks(password, '  secret password  ')
        self.assertEqual(popover.password, '  secret password  ')
        ok = next(button for button in popover.findChildren(QPushButton) if button.text() == 'OK')
        QTest.mouseClick(ok, Qt.MouseButton.LeftButton)
        self.assertEqual(requested.count(), 1)
        password.setFocus()
        QTest.keyClick(password, Qt.Key.Key_Return)
        self.assertEqual(requested.count(), 2)
        self.assertEqual(requested.at(0), [])
        self.assertEqual(requested.at(1), [])
        self.assertEqual((accepted.count(), finished.count()), (0, 0))
        self.assertTrue(popover.isVisible())

    def test_retry_focus_selects_password_without_resubmitting(self) -> None:
        """An import failure can focus/select the existing password for replacement without a second backend request."""
        popover = self.password_popover()
        password = cast(QLineEdit, popover.findChild(QLineEdit, 'pskImportPasswordInput'))
        requested = QSignalSpy(popover.import_requested)
        password.setText('wrong password')
        cast(QPushButton, popover.findChild(QPushButton)).setFocus()
        popover.focus_password()
        self.assertTrue(password.hasFocus())
        self.assertEqual(password.selectedText(), 'wrong password')
        self.assertEqual(requested.count(), 0)

    def test_cancel_emits_rejection_without_import_or_acceptance(self) -> None:
        """Cancellation dismisses an entered password without performing an import."""
        popover = self.password_popover()
        cast(QLineEdit, popover.findChild(QLineEdit, 'pskImportPasswordInput')).setText('secret')
        requested = QSignalSpy(popover.import_requested)
        accepted = QSignalSpy(popover.accepted)
        rejected = QSignalSpy(popover.rejected)
        finished = QSignalSpy(popover.finished)
        cancel = next(button for button in popover.findChildren(QPushButton) if button.text() == 'Cancel')
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        self.assertEqual((requested.count(), accepted.count(), rejected.count(), finished.count()), (0, 0, 1, 1))

    def test_warning_close_button_emits_rejection(self) -> None:
        """Closing the warning does not imply another PSK import attempt."""
        dialog = PSKImportWarningDialog(self.parent)
        self.surfaces.append(dialog)
        dialog.show()
        rejected = QSignalSpy(dialog.rejected)
        buttons = cast(QDialogButtonBox, dialog.findChild(QDialogButtonBox))
        QTest.mouseClick(buttons.button(QDialogButtonBox.StandardButton.Close), Qt.MouseButton.LeftButton)
        self.assertEqual(rejected.count(), 1)
        self.assertFalse(dialog.isVisible())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_warning_file_is_utf8_stripped_and_unavailable_content_has_explicit_fallback(self) -> None:
        """Missing/unreadable warning resources never silently produce an empty dialog."""
        self.warning_path.write_text(' \nWarning with Unicode ☃\n ', encoding='utf-8')
        self.assertEqual(PSKImportWarningDialog._warning_text(), 'Warning with Unicode ☃')
        self.warning_path.unlink()
        self.assertEqual(PSKImportWarningDialog._warning_text(), 'PSK import warning text is unavailable.')
        with patch.object(Path, 'read_text', side_effect=OSError('read denied')):
            self.assertEqual(PSKImportWarningDialog._warning_text(), 'PSK import warning text is unavailable.')


if __name__ == '__main__':
    unittest.main()
