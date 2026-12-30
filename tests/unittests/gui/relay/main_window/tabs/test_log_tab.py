"""Test ordered Relay log rendering without interpreting received text as HTML."""

import os
import unittest

from datetime import datetime

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from src.backend.relay.entities import RelayLogEvent
from src.gui.relay.main_window.tabs.log_tab import RelayLogView


class TestRelayLogView(unittest.TestCase):
    """Keep backend messages literal, ordered and protected from local edits."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for log documents and input delivery."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create an empty log without backend processes."""
        self.view = RelayLogView()

    def tearDown(self) -> None:
        """Release the document and all deferred Qt objects."""
        self.view.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_log_is_initially_empty_and_read_only(self) -> None:
        """Typing into a log cannot forge a backend event."""
        self.assertEqual(self.view.toPlainText(), '')
        self.assertTrue(self.view.isReadOnly())
        QTest.keyClicks(self.view, 'forged message')
        QTest.keyClick(self.view, Qt.Key.Key_Return)
        self.assertEqual(self.view.toPlainText(), '')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_batches_append_in_backend_order_with_their_own_timestamps(self) -> None:
        """A later batch cannot overwrite earlier events or reorder them by timestamp."""
        events = [RelayLogEvent(datetime(2026, 10, 2, 14, 5, 6), 'Alice connected'),
                  RelayLogEvent(datetime(2026, 10, 2, 12, 3, 4), 'Bob disconnected')]
        self.view.append_events(events)
        self.assertEqual(self.view.toPlainText(), '14:05:06 - Alice connected\n12:03:04 - Bob disconnected')
        self.view.append_events([])
        self.view.append_events([RelayLogEvent(datetime(2026, 10, 2, 15, second=1), 'Carol connected')])
        self.assertEqual(self.view.toPlainText(), '14:05:06 - Alice connected\n12:03:04 - Bob disconnected\n15:00:01 - Carol connected')

    def test_received_html_links_and_entities_remain_literal_text(self) -> None:
        """Markup from a received message must not hide warnings or introduce clickable links."""
        message = '<b>WARNING</b> <a href="file:///secret">Bob & Alice</a> &lt;img&gt;'
        self.view.append_events([RelayLogEvent(datetime(2026, 10, 2, 1, 2, 3), message)])
        self.assertEqual(self.view.toPlainText(), '01:02:03 - ' + message)
        block = self.view.document().firstBlock()
        iterator = block.begin()
        while not iterator.atEnd():
            fragment = iterator.fragment()
            self.assertFalse(fragment.charFormat().isAnchor())
            iterator += 1
        self.assertNotIn('<a href=', self.view.toHtml())
