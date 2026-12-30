"""Test shared password, information, and modeless dialog behavior.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from typing import cast, ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QDialog, QFrame, QLabel, QLineEdit, QMessageBox, QPushButton, QWidget

from src.common.statics import MAX_PASSWORD_INPUT_LENGTH
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_ERROR, TEXT_MUTED, TEXT_NEW
from src.gui.common.widgets.dialogs import (
    AboutPopover,
    ChangeMasterPasswordPopover,
    close_modeless_dialogs,
    InfoDialog,
    show_modeless_dialog,
    show_modeless_question,
)
from src.gui.common.widgets.gateway_info import InfoLine, InfoNotice


class TestDialogs(unittest.TestCase):
    """Use actual controls and mock only clipboard writes or activation when observation needs a spy."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for modeless surfaces and clipboard access."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own each surface and restore the shared clipboard after tests."""
        self.owner = QWidget()
        self.owner.show()
        self.addCleanup(self.cleanup_widgets)
        clipboard = self.app.clipboard()
        old_text = clipboard.text()
        self.addCleanup(clipboard.setText, old_text)

    def cleanup_widgets(self) -> None:
        """Close tracked dialogs before deleting their parent."""
        close_modeless_dialogs(self.owner)
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    @staticmethod
    def button(surface: QWidget, text: str) -> QPushButton:
        """Choose a visible action by its user-facing name."""
        return next(button for button in surface.findChildren(QPushButton) if button.text() == text)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_information_rows_keep_distinct_values_and_optional_security_notice(self) -> None:
        """Labels and values remain paired around separators; warning text/color remain intact."""
        lines = [InfoLine('Alice', 'Serial A'), InfoLine('', ''), InfoLine('Bob', 'Serial B'), InfoLine('Charlie', 'Serial C')]
        for notice in (None, InfoNotice('No endpoint security', TEXT_ERROR)):
            with self.subTest(notice=notice):
                dialog = InfoDialog(self.owner, 'Connection', lines, notice)
                labels = dialog.findChildren(QLabel)
                self.assertEqual([label.text() for label in labels if label.property('role') == 'infoLabel'],
                                 ['Alice', 'Bob', 'Charlie'])
                self.assertEqual([label.text() for label in labels if label.property('role') == 'infoValue'],
                                 ['Serial A', 'Serial B', 'Serial C'])
                self.assertEqual(len([frame for frame in dialog.findChildren(QFrame) if type(frame) is QFrame]), 1)
                notices = [label for label in labels if label.property('role') == 'infoNotice']
                self.assertEqual(len(notices), int(notice is not None))
                if notice:
                    self.assertEqual(notices[0].text(), notice.text)
                    self.assertIn(notice.color, notices[0].styleSheet())
                dialog.show()
                self.button(dialog, 'Close').click()
                self.assertFalse(dialog.isVisible())

    def test_noncopy_about_popover_exposes_selectable_project_links(self) -> None:
        """Endpoint links remain selectable labels rather than automatically opening a browser."""
        dialog = AboutPopover(self.owner)
        urls = [label for label in dialog.findChildren(QLabel) if label.text().startswith('https://')]
        self.assertEqual([label.text() for label in urls],
                         ['https://github.com/maqp/tfc/', 'https://github.com/maqp/tfc/wiki'])
        self.assertTrue(all(label.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse
                            for label in urls))
        self.assertTrue(any(label.text().startswith('Version ') for label in dialog.findChildren(QLabel)))
        dialog.show()
        self.button(dialog, 'Close').click()
        self.assertFalse(dialog.isVisible())

    def test_password_inputs_hide_text_and_support_both_arrow_positions(self) -> None:
        """All three password fields are masked regardless of popover placement."""
        for edge in ('top', 'bottom'):
            with self.subTest(edge=edge):
                dialog = ChangeMasterPasswordPopover(self.owner, arrow_edge=edge)
                self.assertEqual([field.echoMode() for field in dialog.findChildren(QLineEdit)],
                                 [QLineEdit.EchoMode.Password] * 3)
                self.assertEqual(dialog.ARROW_EDGE, edge)
                self.assertTrue(dialog.findChildren(QLabel, 'changeMasterPasswordStatus')[0].isHidden())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_password_mismatch_prevents_submission_and_allows_correction(self) -> None:
        """Mismatch highlights the replacement password and cannot emit credentials."""
        dialog = ChangeMasterPasswordPopover(self.owner)
        dialog.show()
        self.app.processEvents()
        current, new, confirm = dialog.findChildren(QLineEdit)
        submitted = QSignalSpy(dialog.submitted)
        current.setText('old secret')
        new.setText('new secret')
        confirm.setText('different')
        self.button(dialog, 'OK').click()
        status = dialog.findChildren(QLabel, 'changeMasterPasswordStatus')[0]
        self.assertEqual(submitted.count(), 0)
        self.assertEqual(status.text(), 'Error: New passwords do not match.')
        self.assertIn(TEXT_CAUTION, status.styleSheet())
        self.assertEqual(new.selectedText(), 'new secret')
        self.assertTrue(all(field.isEnabled() for field in (current, new, confirm)))
        confirm.setText('new secret')
        QTest.keyClick(confirm, Qt.Key.Key_Return)
        self.assertEqual(submitted.count(), 1)
        self.assertEqual(submitted.at(0), ['old secret', 'new secret'])
        self.assertEqual(dialog.current_password, 'old secret')
        self.assertEqual(dialog.new_password, 'new secret')
        self.assertFalse(any(field.isEnabled() for field in (current, new, confirm)))
        dialog.show_caution('Invalid current password')
        self.assertEqual(status.text(), 'Invalid current password')
        self.assertTrue(all(field.isEnabled() for field in (current, new, confirm)))
        self.button(dialog, 'Cancel').click()
        self.assertFalse(dialog.isVisible())

    def test_oversized_passwords_prevent_submission_and_select_offending_field(self) -> None:
        """Reject each oversized credential before sending it to the backend."""
        for index in range(3):
            with self.subTest(field=index):
                dialog = ChangeMasterPasswordPopover(self.owner)
                dialog.show()
                self.app.processEvents()
                fields = dialog.findChildren(QLineEdit)
                for field in fields:
                    field.setText('secret')
                oversized = 'x' * (MAX_PASSWORD_INPUT_LENGTH + 1)
                fields[index].setText(oversized)
                submitted = QSignalSpy(dialog.submitted)
                self.button(dialog, 'OK').click()
                status = dialog.findChildren(QLabel, 'changeMasterPasswordStatus')[0]
                self.assertEqual(submitted.count(), 0)
                self.assertEqual(status.text(),
                                 f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
                self.assertIn(TEXT_CAUTION, status.styleSheet())
                self.assertEqual(fields[index].selectedText(), oversized)
                self.assertIs(dialog.focusWidget(), fields[index])
                self.assertTrue(all(field.isEnabled() for field in fields))
                dialog.close()

    def test_password_return_moves_focus_and_success_accepts_only_after_timer(self) -> None:
        """Submission remains disabled during progress and successful feedback is displayed before closing."""
        dialog = ChangeMasterPasswordPopover(self.owner)
        dialog.show()
        self.app.processEvents()
        current, new, confirm = dialog.findChildren(QLineEdit)
        QTest.keyClick(current, Qt.Key.Key_Return)
        self.assertIs(dialog.focusWidget(), new)
        QTest.keyClick(new, Qt.Key.Key_Return)
        self.assertIs(dialog.focusWidget(), confirm)
        dialog.show_progress('Re-keying DB 2/6')
        status = dialog.findChildren(QLabel, 'changeMasterPasswordStatus')[0]
        self.assertEqual(status.text(), 'Re-keying DB 2/6')
        self.assertIn(TEXT_MUTED, status.styleSheet())
        self.assertFalse(current.isEnabled())
        accepted = QSignalSpy(dialog.accepted)
        self.assertEqual(dialog.SUCCESS_DISMISS_MS, 1500)
        dialog.SUCCESS_DISMISS_MS = 1
        dialog.show_success()
        self.assertEqual(status.text(), 'Master password successfully changed.')
        self.assertIn(TEXT_NEW, status.styleSheet())
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(accepted.wait(1000))
        self.assertEqual(accepted.count(), 1)

    def test_relay_copy_links_use_clicked_url_and_feedback_stays_inside_surface(self) -> None:
        """Copying the Wiki cannot copy the Website URL or replace the security notice."""
        dialog = AboutPopover(self.owner, copy_links=True, notice=InfoNotice('Software isolation', TEXT_CAUTION))
        dialog.show()
        self.app.processEvents()
        dialog.set_accent_color('#123456')
        self.assertIn('#123456', dialog.styleSheet())
        urls = ['https://github.com/maqp/tfc/', 'https://github.com/maqp/tfc/wiki']
        clipboard = self.app.clipboard()
        feedback = next(label for label in dialog.findChildren(QLabel) if label.property('role') == 'aboutCopyFeedback')
        for url in reversed(urls):
            with patch.object(clipboard, 'setText', wraps=clipboard.setText) as write:
                self.button(dialog, url).click()
            write.assert_called_once_with(url)
            self.assertEqual(clipboard.text(), url)
            self.assertTrue(feedback.isVisible())
            self.assertGreaterEqual(feedback.x(), dialog.COPY_FEEDBACK_MARGIN)
            self.assertLessEqual(feedback.geometry().right(), dialog.width() - dialog.COPY_FEEDBACK_MARGIN)
        dialog._copy_feedback_timer.setInterval(1)
        timeout = QSignalSpy(dialog._copy_feedback_timer.timeout)
        dialog._copy_feedback_timer.start()
        self.assertTrue(timeout.wait(1000))
        self.assertTrue(feedback.isHidden())
        notice = next(label for label in dialog.findChildren(QLabel) if label.property('role') == 'aboutSecurityNotice')
        self.assertEqual(notice.text(), 'Software isolation')
        self.assertIn(TEXT_CAUTION, notice.styleSheet())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_tracking_is_scoped_to_owner_and_handles_individual_and_bulk_closure(self) -> None:
        """Closing Alice's dialogs must leave Bob's modeless dialog open."""
        bob = QWidget(self.owner)
        alice_dialog = QDialog(self.owner)
        popover = AboutPopover(self.owner)
        bob_dialog = QDialog(bob)
        with patch.object(QWidget, 'activateWindow') as activate:
            self.assertIs(show_modeless_dialog(self.owner, alice_dialog, activate=False), alice_dialog)
        activate.assert_not_called()
        self.assertTrue(alice_dialog.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating))
        self.assertFalse(alice_dialog.isModal())
        show_modeless_dialog(self.owner, popover)
        show_modeless_dialog(bob, bob_dialog)
        alice_dialog.accept()
        close_modeless_dialogs(self.owner)
        self.assertFalse(popover.isVisible())
        self.assertTrue(bob_dialog.isVisible())
        close_modeless_dialogs(bob)
        self.assertFalse(bob_dialog.isVisible())
        close_modeless_dialogs(self.owner)
        # QDialog can emit finished again after its tracking entry has been removed.
        alice_dialog.reject()

    def test_modeless_questions_choose_one_action_and_default_to_no(self) -> None:
        """Yes, No, and window closure trigger only their own supplied callbacks."""
        for choice, has_rejected in (('yes', True), ('no', True), ('close', True), ('no', False), ('close', False)):
            with self.subTest(choice=choice, has_rejected=has_rejected):
                events = []
                box = show_modeless_question(self.owner, 'Clear history', 'Delete packets?',
                                              accepted=lambda: events.append('yes'),
                                              rejected=(lambda: events.append('no')) if has_rejected else None)
                self.assertEqual(box.defaultButton(), box.button(QMessageBox.StandardButton.No))
                self.assertFalse(box.isModal())
                if choice == 'close':
                    box.close()
                else:
                    box.button(QMessageBox.StandardButton.Yes if choice == 'yes' else QMessageBox.StandardButton.No).click()
                self.assertEqual(events, ['yes'] if choice == 'yes' else ['no'] if has_rejected else [])


if __name__ == '__main__':
    unittest.main()
