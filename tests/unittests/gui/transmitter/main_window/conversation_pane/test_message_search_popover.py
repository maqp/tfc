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

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.gui.common.theme.colors import TEXT_MUTED
from src.gui.transmitter.main_window.conversation_pane.message_search_popover import MessageSearchPopover


class TestMessageSearchPopover(unittest.TestCase):
    """Test the actual Transmitter search form, result rows and native input events."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Use Qt for popover layout, mouse clicks, and keyboard events."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Display a search form and retain an outgoing message."""
        self.owner = QWidget()
        self.owner.resize(900, 700)
        self.owner.show()
        self.popover = MessageSearchPopover(self.owner)
        self.popover.adjustSize()
        self.popover.show()
        self.message = MessageHistoryDisplay(datetime(2026, 7, 16, 14, 2, 31), '<Backend sender>',
                                             '<tag> & onion 🧅', False, is_from_user=True)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Delete the owner after pending popover callbacks finish."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_initial_form_shows_muted_input_right_hand_actions_and_history_off(self) -> None:
        """Present the requested input, top-right pointer and actions before any search."""
        popover = self.popover
        self.assertEqual(popover.windowTitle(), 'Search messages')
        self.assertEqual(popover.ARROW_EDGE, 'top')
        self.assertGreater(popover._arrow_tip_x, popover.width() // 2)
        self.assertEqual(popover.search_input.text(), '')
        self.assertEqual(popover.search_input.placeholderText(), 'Search messages')
        self.assertIn(TEXT_MUTED, popover.search_input.styleSheet())
        self.assertFalse(popover.search_input.isReadOnly())
        self.assertEqual(popover.cancel_button.text(), 'Cancel')
        self.assertEqual(popover.search_button.text(), 'Search')
        self.assertLess(popover.search_input.x(), popover.cancel_button.x())
        self.assertLess(popover.cancel_button.x(), popover.search_button.x())
        self.assertFalse(popover.history_toggle.isChecked())
        self.assertEqual(popover.history_toggle.accessibleName(), 'Search in History')
        label = next(label for label in popover.findChildren(QLabel) if label.text() == 'Search in History')
        self.assertIs(label.buddy(), popover.history_toggle)
        self.assertTrue(popover.results.isHidden())
        self.assertTrue(popover.empty_label.isHidden())

    def test_search_button_and_enter_submit_the_full_query_once_without_closing(self) -> None:
        """Preserve empty and long Unicode input from the button, line edit and popover."""
        submitted = QSignalSpy(self.popover.submitted)
        finished = QSignalSpy(self.popover.finished)
        queries = ('', '  Straße <tag> & onion 🧅\n' + 'long query ' * 400 + '\t ')
        for query in queries:
            for action in ('button', 'input_return', 'input_enter', 'popover_return', 'popover_enter'):
                with self.subTest(query_length=len(query), action=action):
                    self.popover.search_input.setText(query)
                    before = submitted.count()
                    if action == 'button':
                        QTest.mouseClick(self.popover.search_button, Qt.MouseButton.LeftButton)
                    else:
                        target = self.popover.search_input if action.startswith('input') else self.popover
                        key = Qt.Key.Key_Return if action.endswith('return') else Qt.Key.Key_Enter
                        QTest.keyClick(target, key)
                    self.assertEqual(submitted.count(), before + 1)
                    self.assertEqual(submitted.at(before), [query])
                    self.assertEqual(self.popover.search_input.text(), query)
                    self.assertTrue(self.popover.isVisible())
                    self.assertEqual(finished.count(), 0)

    def test_cancel_rejects_without_submitting_or_selecting(self) -> None:
        """Dismiss the form once when Cancel is clicked."""
        rejected = QSignalSpy(self.popover.rejected)
        finished = QSignalSpy(self.popover.finished)
        submitted = QSignalSpy(self.popover.submitted)
        selected = QSignalSpy(self.popover.message_selected)
        self.popover.search_input.setText('Unsubmitted query')
        QTest.mouseClick(self.popover.cancel_button, Qt.MouseButton.LeftButton)
        self.assertTrue(self.popover.isHidden())
        self.assertEqual(rejected.count(), 1)
        self.assertEqual(finished.count(), 1)
        self.assertEqual(submitted.count(), 0)
        self.assertEqual(selected.count(), 0)

    def test_escape_from_input_rejects_while_unrelated_keys_leave_search_open(self) -> None:
        """Close on Escape from the focused input and ignore unrelated keys."""
        rejected = QSignalSpy(self.popover.rejected)
        submitted = QSignalSpy(self.popover.submitted)
        self.popover.search_input.setFocus()
        QTest.keyClick(self.popover, Qt.Key.Key_F1)
        self.assertTrue(self.popover.isVisible())
        self.assertEqual(rejected.count(), 0)
        self.assertEqual(submitted.count(), 0)
        QTest.keyClick(self.popover.search_input, Qt.Key.Key_Escape)
        self.assertTrue(self.popover.isHidden())
        self.assertEqual(rejected.count(), 1)
        self.assertEqual(submitted.count(), 0)

    def test_confirmed_history_scope_is_silent_and_subsequent_user_clicks_emit(self) -> None:
        """Apply confirmed access without another authentication request and restore user signals."""
        toggled = QSignalSpy(self.popover.history_toggle.toggled)
        submitted = QSignalSpy(self.popover.submitted)
        for enabled in (True, True, False, True):
            self.popover.set_history_enabled(enabled)
            self.assertEqual(self.popover.history_toggle.isChecked(), enabled)
            self.assertFalse(self.popover.history_toggle.signalsBlocked())
            self.assertEqual(toggled.count(), 0)
        for index, enabled in enumerate((False, True)):
            QTest.mouseClick(self.popover.history_toggle, Qt.MouseButton.LeftButton)
            self.assertEqual(self.popover.history_toggle.isChecked(), enabled)
            self.assertEqual(toggled.count(), index + 1)
            self.assertEqual(toggled.at(index), [enabled])
        self.assertEqual(submitted.count(), 0)

    def test_results_show_me_literal_wrapped_content_and_right_aligned_timestamps(self) -> None:
        """Keep the Transmitter author label fixed while displaying full backend text literally."""
        messages = [replace(self.message, content=self.message.content + '\n' + 'wrapped text ' * 60),
                    replace(self.message, timestamp=self.message.timestamp + timedelta(seconds=1), is_from_user=False)]
        self.popover.show_results(messages)
        self.app.processEvents()
        self.assertTrue(self.popover.results.isVisible())
        self.assertTrue(self.popover.empty_label.isHidden())
        self.assertEqual(self.popover.results.count(), 2)
        self.assertEqual(self.popover.results.horizontalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        for index, message in enumerate(messages):
            with self.subTest(index=index):
                item = self.popover.results.item(index)
                self.assertIs(item.data(Qt.ItemDataRole.UserRole), message)
                row = self.popover.results.itemWidget(item)
                layout = row.layout()
                if not isinstance(layout, QGridLayout):
                    self.fail('Expected a grid layout for the message row')

                sender_item    = layout.itemAtPosition(0, 0)
                timestamp_item = layout.itemAtPosition(0, 1)
                content_item   = layout.itemAtPosition(1, 0)
                assert sender_item is not None and timestamp_item is not None and content_item is not None
                sender    = cast(QLabel, sender_item.widget())
                timestamp = cast(QLabel, timestamp_item.widget())
                content   = cast(QLabel, content_item.widget())
                self.assertEqual(sender.text(), 'Me')
                self.assertEqual(sender.textFormat(), Qt.TextFormat.PlainText)
                self.assertEqual(timestamp.text(), f'{message.timestamp:%Y-%m-%d %H:%M:%S}')
                self.assertEqual(timestamp_item.alignment(), Qt.AlignmentFlag.AlignRight)
                self.assertIn(TEXT_MUTED, timestamp.styleSheet())
                self.assertEqual(content.text(), message.content)
                self.assertEqual(content.textFormat(), Qt.TextFormat.PlainText)
                self.assertTrue(content.wordWrap())
                self.assertTrue(row.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents))
                self.assertEqual(item.sizeHint().height(), layout.totalHeightForWidth(row.width()))
        self.assertGreater(self.popover.results.item(0).sizeHint().height(), self.popover.results.item(1).sizeHint().height())

    def test_repeated_searches_replace_results_and_empty_notice_without_resetting_input_or_scope(self) -> None:
        """Remove stale matches and preserve the user's query and confirmed history selection."""
        self.popover.search_input.setText('  Exact query 🧅  ')
        self.popover.set_history_enabled(True)
        selected = QSignalSpy(self.popover.message_selected)
        replacement = replace(self.message, content='Replacement result')
        for messages in ([], [self.message], [], [replacement]):
            self.popover.show_results(messages)
            self.assertEqual(self.popover.results.count(), len(messages))
            self.assertEqual(self.popover.results.isVisible(), bool(messages))
            self.assertEqual(self.popover.empty_label.isVisible(), not messages)
            self.assertEqual(self.popover.empty_label.text(), 'No matching messages')
            self.assertIn(TEXT_MUTED, self.popover.empty_label.styleSheet())
            self.assertEqual(self.popover.search_input.text(), '  Exact query 🧅  ')
            self.assertTrue(self.popover.history_toggle.isChecked())
            if messages:
                self.assertIs(self.popover.results.item(0).data(Qt.ItemDataRole.UserRole), messages[0])
        self.assertEqual(selected.count(), 0)

    def test_scrolled_result_click_emits_the_exact_duplicate_message(self) -> None:
        """Scroll past repeated message bodies and select one result by clicking its label."""
        messages = [replace(self.message, timestamp=self.message.timestamp + timedelta(seconds=index))
                    for index in range(40)]
        self.popover.show_results(messages)
        self.app.processEvents()
        selected = QSignalSpy(self.popover.message_selected)
        self.assertGreater(self.popover.results.verticalScrollBar().maximum(), 0)
        item = self.popover.results.item(30)
        self.popover.results.scrollToItem(item)
        self.app.processEvents()
        QTest.mouseClick(self.popover.results.viewport(), Qt.MouseButton.LeftButton,
                         pos=self.popover.results.visualItemRect(item).center())
        self.assertEqual(selected.count(), 1)
        self.assertIs(selected.at(0)[0], messages[30])
        self.assertTrue(self.popover.isVisible())


if __name__ == '__main__':
    unittest.main()
