"""Test Receiver transcript placeholders and file approval controls.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from datetime import datetime
from typing import ClassVar

from PySide6.QtCore import QCoreApplication, QEvent, QRect, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QWidget

from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.gui.common.widgets.buttons import ActionButton
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog


os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

TIMESTAMP = datetime(2026, 12, 27, 12)


class TestEphemeralMsgLog(unittest.TestCase):
    """Use the actual transcript viewport and resize events."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep an application alive for transcript widgets."""
        app = QApplication.instance()
        cls.app = app if isinstance(app, QApplication) else QApplication([])

    def setUp(self) -> None:
        """Display an empty session transcript."""
        self.log = EphemeralMsgLog()
        self.log.resize(500, 350)
        self.log.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Dispose of the transcript and its viewport child."""
        self.log.close()
        self.log.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_placeholder_is_hidden_centered_and_does_not_intercept_transcript_interaction(self) -> None:
        """An empty-session notice overlays the viewport without becoming message content or a mouse target."""
        label = self.log._session_placeholder
        self.assertIs(label.parentWidget(), self.log.viewport())
        self.assertEqual(label.text(), self.log.SESSION_PLACEHOLDER)
        self.assertEqual(label.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertTrue(label.wordWrap())
        self.assertTrue(label.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
        self.assertTrue(label.isHidden())
        self.assertEqual(self.log.toPlainText(), '')

    def test_approval_rows_follow_the_pending_file_list(self) -> None:
        """Reuse pending file buttons, hide rows without space, and delete resolved rows."""
        report = PendingFileNotice(b'first', 'Alice', TIMESTAMP, 'report.txt', '8.0B')
        photo  = PendingFileNotice(b'second', 'Alice', TIMESTAMP, 'photo.png', '3.0KiB')
        self.log.set_pending_files([report, photo])

        report_name = self.log.file_approval_row_name(report.file_id)
        photo_name  = self.log.file_approval_row_name(photo.file_id)
        report_row  = self.log.viewport().findChild(QWidget, report_name)
        photo_row   = self.log.viewport().findChild(QWidget, photo_name)
        assert report_row is not None
        assert photo_row is not None

        unrelated_image = f'<img src="{self.log.FILE_APPROVAL_IMAGE}" width="1" height="1" />'
        self.log.setHtml(unrelated_image + self.log.file_approval_html(report.file_id))
        self.assertTrue(report_row.isVisible())
        self.assertTrue(photo_row.isHidden())

        self.log.set_pending_files([photo])
        self.assertTrue(report_row.isHidden())
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertIsNone(self.log.viewport().findChild(QWidget, report_name))
        self.assertIs(self.log.viewport().findChild(QWidget, photo_name), photo_row)

        self.log.setHtml(self.log.file_approval_html(photo.file_id))
        self.assertTrue(photo_row.isVisible())
        self.log.setHtml('<p>Conversation continues</p>')
        self.assertTrue(photo_row.isHidden())

        self.log.set_pending_files([])
        self.log.setHtml('<p>All files resolved</p>')
        self.assertEqual(self.log.toPlainText(), 'All files resolved')

    def test_approval_row_scrolls_with_its_file_card(self) -> None:
        """Hide file controls offscreen and restore their position when scrolling back."""
        file = PendingFileNotice(b'report', 'Alice', TIMESTAMP, 'report.txt', '8.0B')
        self.log.set_pending_files([file])
        self.log.setHtml(self.log.file_approval_html(file.file_id) + '<p>Later message</p>' * 60)

        scrollbar = self.log.verticalScrollBar()
        row       = self.log.viewport().findChild(QWidget, self.log.file_approval_row_name(file.file_id))
        assert row is not None
        self.assertTrue(row.isVisible())
        visible_geometry = row.geometry()

        self.assertGreater(scrollbar.maximum(), 0)
        scrollbar.setValue(scrollbar.maximum())
        self.assertTrue(row.isHidden())
        self.assertLess(row.y(), visible_geometry.y())

        scrollbar.setValue(scrollbar.minimum())
        self.assertTrue(row.isVisible())
        self.assertEqual(row.geometry(), visible_geometry)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_show_and_hide_placeholder_preserve_session_content(self) -> None:
        """The renderer can toggle the notice without inserting, clearing or replacing messages."""
        self.log.setPlainText('Alice private session message')
        self.log.show_session_placeholder()
        self.assertTrue(self.log._session_placeholder.isVisible())
        self.assertEqual(self.log.toPlainText(), 'Alice private session message')
        self.log.hide_session_placeholder()
        self.assertTrue(self.log._session_placeholder.isHidden())
        self.assertEqual(self.log.toPlainText(), 'Alice private session message')

    def test_approval_buttons_send_their_own_file_decisions(self) -> None:
        """Send the exact file ID and choice when either approval button is clicked."""
        report = PendingFileNotice(b'first', 'Alice', TIMESTAMP, 'report.txt', '8.0B')
        photo  = PendingFileNotice(b'second', 'Alice', TIMESTAMP, 'photo.png', '3.0KiB')
        self.log.set_pending_files([report, photo])
        self.log.setHtml(self.log.file_approval_html(report.file_id) + '<br>'
                         + self.log.file_approval_html(photo.file_id))

        decisions = QSignalSpy(self.log.file_decision_requested)
        for file, choice in ((report, 'Accept'), (photo, 'Reject')):
            with self.subTest(file=file.file_name, choice=choice):
                row = self.log.viewport().findChild(QWidget, self.log.file_approval_row_name(file.file_id))
                assert row is not None
                self.assertTrue(row.isVisible())
                button, = [button for button in row.findChildren(ActionButton) if button.text() == choice]
                self.assertEqual(button.accessibleName(), f'{choice} {file.file_name}')
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)

        self.assertEqual(decisions.count(), 2)
        self.assertEqual(decisions.at(0), [report.file_id, True])
        self.assertEqual(decisions.at(1), [photo.file_id, False])

    def test_resize_keeps_placeholder_in_viewport_with_nonnegative_width(self) -> None:
        """Both ordinary resizing and a viewport narrower than the label margins preserve safe geometry."""
        self.log.show_session_placeholder()
        for width, height in ((600, 400), (30, 120)):
            with self.subTest(size=(width, height)):
                self.log.resize(width, height)
                self.app.processEvents()
                viewport = self.log.viewport()
                self.assertEqual(self.log._session_placeholder.geometry(),
                                 QRect(24, 0, max(0, viewport.width() - 48), viewport.height()))
                self.assertTrue(self.log._session_placeholder.isVisible())
        self.assertEqual(self.log._session_placeholder.width(), 0)


if __name__ == '__main__':
    unittest.main()
