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

from dataclasses import replace
from datetime import datetime, timedelta
from typing import cast, ClassVar

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QGridLayout, QLabel, QWidget

from src.gui.common.theme.colors import TEXT_MUTED
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.main_window.conversation_pane.message_search_popover import ReceiverMessageSearchPopover


class TestReceiverMessageSearchPopover(unittest.TestCase):
    """Test actual result rows, mouse selection, keyboard dismissal and expiry."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for result layout and native input events."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a log owner and the stored sent and received messages."""
        self.owner = QWidget()
        self.owner.resize(900, 700)
        self.owner.show()
        self.message = MessageDisplay(datetime(2026, 7, 16, 14, 2, 31), '<Alice>', '<tag> & onion 🧅',
                                      False, False, False)
        self.query = '  Straße <tag> & onion 🧅\n' + 'long query ' * 400 + '\t '

    def tearDown(self) -> None:
        """Delete the owner after pending popover callbacks finish."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def open_results(self, messages: list[MessageDisplay]) -> ReceiverMessageSearchPopover:
        """Display a populated result surface using its normal Qt layout."""
        popover = ReceiverMessageSearchPopover(self.owner, self.query, messages)
        popover.adjustSize()
        popover.show()
        self.app.processEvents()
        return popover

    def test_rows_preserve_full_plain_text_sender_timestamp_and_wrapping(self) -> None:
        """Keep backend text literal and place the author and timestamp above each body."""
        incoming = replace(self.message, content=self.message.content + '\n' + 'wrapped text ' * 60)
        outgoing = replace(self.message, timestamp=self.message.timestamp + timedelta(seconds=1),
                           sender='Outgoing backend label', is_from_user=True)
        popover = self.open_results([incoming, outgoing])
        self.assertEqual(popover.windowTitle(), 'Search results')
        self.assertEqual(popover.query_input.text(), self.query)
        self.assertTrue(popover.query_input.isReadOnly())
        self.assertEqual(popover.results.count(), 2)
        self.assertTrue(popover.results.isVisible())
        self.assertEqual(popover.results.horizontalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        for index, message in enumerate((incoming, outgoing)):
            with self.subTest(index=index):
                item = popover.results.item(index)
                self.assertIs(item.data(Qt.ItemDataRole.UserRole), message)
                row = popover.results.itemWidget(item)
                layout = row.layout()
                if not isinstance(layout, QGridLayout):
                    self.fail('Expected a grid layout for the search result row.')
                sender_item = layout.itemAtPosition(0, 0)
                timestamp_item = layout.itemAtPosition(0, 1)
                content_item = layout.itemAtPosition(1, 0)
                assert sender_item is not None and timestamp_item is not None and content_item is not None
                sender = cast(QLabel, sender_item.widget())
                timestamp = cast(QLabel, timestamp_item.widget())
                content = cast(QLabel, content_item.widget())
                self.assertEqual(sender.text(), 'Me' if message.is_from_user else message.sender)
                self.assertEqual(sender.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(timestamp.text(), f'{message.timestamp:%Y-%m-%d %H:%M:%S}')
                self.assertEqual(timestamp_item.alignment(), Qt.AlignmentFlag.AlignRight)
                self.assertIn(TEXT_MUTED, timestamp.styleSheet())
                self.assertEqual(content.text(), message.content)
                self.assertEqual(content.textFormat(), Qt.TextFormat.PlainText)
                self.assertTrue(content.wordWrap())
                self.assertTrue(row.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
                self.assertEqual(item.sizeHint().height(), layout.totalHeightForWidth(row.width()))
        self.assertGreater(popover.results.item(0).sizeHint().height(), popover.results.item(1).sizeHint().height())
        self.assertTrue(all(label.isHidden() for label in popover.findChildren(QLabel)
                            if label.text() == 'No matching messages'))

    def test_empty_results_show_a_muted_notice_and_do_not_expire(self) -> None:
        """Keep an empty result snapshot visible without a blank scroll region."""
        popover = self.open_results([])
        self.assertEqual(popover.query_input.text(), self.query)
        self.assertTrue(popover.results.isHidden())
        notice = next(label for label in popover.findChildren(QLabel) if label.text() == 'No matching messages')
        self.assertTrue(notice.isVisible())
        self.assertIn(TEXT_MUTED, notice.styleSheet())
        popover.prune_expired_messages(int(self.message.timestamp.timestamp()))
        self.assertTrue(popover.isVisible())

    def test_scrolled_mouse_click_emits_the_exact_duplicate_message(self) -> None:
        """Send the selected row once even when every result has the same body."""
        messages = [replace(self.message, timestamp=self.message.timestamp + timedelta(seconds=index))
                    for index in range(40)]
        popover = self.open_results(messages)
        selected = QSignalSpy(popover.message_selected)
        self.assertGreater(popover.results.verticalScrollBar().maximum(), 0)
        item = popover.results.item(30)
        popover.results.scrollToItem(item)
        self.app.processEvents()
        QTest.mouseClick(popover.results.viewport(), Qt.MouseButton.LeftButton,
                         pos=popover.results.visualItemRect(item).center())
        self.assertEqual(selected.count(), 1)
        self.assertIs(selected.at(0)[0], messages[30])

    def test_close_button_and_escape_reject_without_selecting_a_message(self) -> None:
        """Close once from either control while unrelated keys leave results open."""
        for action in ('close', 'escape'):
            with self.subTest(action=action):
                popover = self.open_results([self.message])
                rejected = QSignalSpy(popover.rejected)
                finished = QSignalSpy(popover.finished)
                selected = QSignalSpy(popover.message_selected)
                QTest.keyClick(popover, Qt.Key.Key_F1)
                self.assertTrue(popover.isVisible())
                self.assertEqual(rejected.count(), 0)
                if action == 'close':
                    QTest.mouseClick(popover.close_button, Qt.MouseButton.LeftButton)
                else:
                    QTest.keyClick(popover, Qt.Key.Key_Escape)
                self.assertTrue(popover.isHidden())
                self.assertEqual(rejected.count(), 1)
                self.assertEqual(finished.count(), 1)
                self.assertEqual(selected.count(), 0)

    def test_expiry_closes_the_snapshot_at_or_after_any_message_deadline(self) -> None:
        """Keep untimed and future results until a displayed row reaches its deletion time."""
        deadline = int(self.message.timestamp.timestamp()) + 60
        for now in (deadline, deadline + 1):
            with self.subTest(now=now):
                messages = [self.message, replace(self.message, delete_at=deadline),
                            replace(self.message, delete_at=deadline + 10)]
                popover = self.open_results(messages)
                rejected = QSignalSpy(popover.rejected)
                popover.prune_expired_messages(deadline - 1)
                self.assertTrue(popover.isVisible())
                self.assertEqual(rejected.count(), 0)
                popover.prune_expired_messages(now)
                self.assertTrue(popover.isHidden())
                self.assertEqual(rejected.count(), 1)


if __name__ == '__main__':
    unittest.main()
