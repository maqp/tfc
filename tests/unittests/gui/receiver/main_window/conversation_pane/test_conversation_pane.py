"""Test Receiver conversation identity presentation and switching between transcript and PSK views.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication

from src.gui.receiver.main_window.conversation_pane.conversation_pane import ReceiverConversationPane


class TestReceiverConversationPane(unittest.TestCase):
    """Use real child widgets to verify the pane owns and displays the intended view."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for widget construction."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Display an empty conversation pane."""
        self.pane = ReceiverConversationPane()
        self.pane.resize(900, 650)
        self.pane.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Dispose of the owned child graph after each test."""
        self.pane.close()
        self.pane.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_pane_has_no_selected_identity_and_a_read_only_transcript(self) -> None:
        """Construction shows session messages and exposes no empty metadata or import form."""
        self.assertEqual(self.pane.conversation_title.text(), 'No contact selected')
        self.assertEqual(self.pane.conversation_meta.text(), '')
        self.assertTrue(self.pane.conversation_meta.isHidden())
        self.assertEqual(self.pane.conversation_meta.property('role'), 'panelFill')
        self.assertTrue(self.pane.messages.isReadOnly())
        self.assertEqual(self.pane.body_stack.count(), 2)
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)
        self.assertTrue(self.pane.printed_psk_import.isHidden())
        for view in (self.pane.messages, self.pane.printed_psk_import):
            self.assertIs(view.parentWidget(), self.pane.body_stack)
        self.assertIs(self.pane.conversation_title.parentWidget(), self.pane.conversation_header)

    def test_conversation_name_and_metadata_cannot_render_untrusted_markup(self) -> None:
        """Contact/group names and identifiers remain literal text rather than altered verification presentation."""
        self.pane.conversation_title.setText('<b>Verified Alice</b>')
        self.pane.conversation_meta.setText('<img src="remote-image">')
        for label, text in ((self.pane.conversation_title, '<b>Verified Alice</b>'),
                            (self.pane.conversation_meta, '<img src="remote-image">')):
            with self.subTest(text=text):
                self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(label.text(), text)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_switching_views_selects_exact_widget_and_preserves_content_without_requesting_import(self) -> None:
        """Pane switching changes presentation; the PSK flow owns credential reset and backend actions."""
        self.pane.messages.setPlainText('Alice session message')
        self.pane.printed_psk_import._password.setText('pending secret')
        printed_requested = QSignalSpy(self.pane.printed_psk_import.import_requested)
        for show, target in ((self.pane.show_printed_psk_import, self.pane.printed_psk_import),
                             (self.pane.show_messages, self.pane.messages)):
            with self.subTest(view=type(target).__name__):
                show()
                self.assertIs(self.pane.body_stack.currentWidget(), target)
                self.assertTrue(target.isVisible())
                self.assertEqual(self.pane.messages.toPlainText(), 'Alice session message')
                self.assertEqual(self.pane.printed_psk_import._password.text(), 'pending secret')
        self.assertEqual(printed_requested.count(), 0)

    def test_two_panes_keep_message_and_credential_widgets_independent(self) -> None:
        """Constructing a second page cannot reuse another page's transcript or entered credentials."""
        other = ReceiverConversationPane()
        self.addCleanup(other.deleteLater)
        self.pane.messages.setPlainText('private message')
        self.pane.printed_psk_import._password.setText('private password')
        self.pane.show_printed_psk_import()
        self.assertEqual(other.messages.toPlainText(), '')
        self.assertEqual(other.printed_psk_import._password.text(), '')
        self.assertIs(other.body_stack.currentWidget(), other.messages)
        self.assertIsNot(other.messages, self.pane.messages)
        self.assertIsNot(other.printed_psk_import, self.pane.printed_psk_import)


if __name__ == '__main__':
    unittest.main()
