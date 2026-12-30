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

from datetime import datetime, timedelta
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt, QTimer
from PySide6.QtWidgets import QApplication, QDialog, QDialogButtonBox, QWidget

from src.common.entities.message_revision import MessageRevision
from src.gui.common.message_revisions_dialog import MessageRevisionsDialog


class TestMessageRevisionsDialog(unittest.TestCase):
    """Test revision navigation and plaintext cleanup using real Qt widgets."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application while dialogs and their previews are tested."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create an owned dialog with independently rendered revision content."""
        self.owner = QWidget()
        self.addCleanup(self.cleanup_widgets)

        timestamp = datetime(2026, 7, 16, 14, 2, 31, 123456)
        self.revisions: tuple[MessageRevision, ...] = (
            MessageRevision(timestamp, 'original'),
            MessageRevision(timestamp + timedelta(seconds=1), 'edited'))
        self.render = Mock(side_effect=['<p>original</p>', '<p>edited</p>'])

    def cleanup_widgets(self) -> None:
        """Delete owned dialogs and deliver deferred deletion events."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def show_dialog(self, *, delete_at: int = 0) -> MessageRevisionsDialog:
        """Construct and lay out the dialog before interacting with its widgets."""
        dialog = MessageRevisionsDialog(self.owner, self.revisions, self.render, delete_at=delete_at)
        self.owner.show()
        dialog.show()
        self.app.processEvents()
        return dialog

    def test_dialog_initially_shows_latest_revision_with_precise_timestamp_tooltips(self) -> None:
        """Show the newest revision while preserving the full timestamps in the list."""
        dialog = self.show_dialog()
        self.assertEqual(dialog.windowTitle(), 'Message revisions')
        self.assertEqual(dialog.windowModality(), Qt.WindowModality.WindowModal)
        self.assertTrue(dialog.testAttribute(Qt.WidgetAttribute.WA_DeleteOnClose))
        self.assertTrue(dialog.preview.isReadOnly())
        self.assertEqual(dialog.revision_list.count(), 2)
        self.assertEqual(dialog.revision_list.currentRow(), 1)
        self.assertEqual(dialog.preview.toPlainText(), 'edited')
        self.render.assert_has_calls([call(revision) for revision in self.revisions])
        self.assertEqual(self.render.call_count, 2)
        for index, label in enumerate(('Original', 'Edit 1')):
            item = dialog.revision_list.item(index)
            self.assertEqual(item.text(), f'2026-07-16 14:02:{31 + index}\n{label}')
            self.assertEqual(item.toolTip(), f'2026-07-16 14:02:{31 + index}.123456')
        timer = dialog.findChild(QTimer)
        assert timer is not None
        self.assertFalse(timer.isActive())

    # noinspection PyProtectedMember
    def test_revision_selection_resets_scroll_and_ignores_out_of_range_rows(self) -> None:
        """Navigate cached previews without rendering again or retaining old scroll position."""
        self.render.side_effect = ['<p>' + '<br>'.join(f'line {index}' for index in range(100)) + '</p>',
                                   '<p>edited</p>']
        dialog = self.show_dialog()
        dialog.revision_list.setCurrentRow(0)
        scrollbar = dialog.preview.verticalScrollBar()
        self.assertGreater(scrollbar.maximum(), 0)
        scrollbar.setValue(scrollbar.maximum())
        dialog.revision_list.setCurrentRow(1)
        dialog.revision_list.setCurrentRow(0)
        self.assertEqual(scrollbar.value(), 0)
        self.assertIn('line 99', dialog.preview.toPlainText())

        before = dialog.preview.toHtml()
        for row in (-1, len(self.revisions)):
            dialog._select_revision(row)
            self.assertEqual(dialog.preview.toHtml(), before)
        self.assertEqual(self.render.call_count, 2)

    # noinspection PyProtectedMember
    def test_empty_history_has_no_preview_or_selected_row(self) -> None:
        """Allow an empty revision snapshot without inventing content."""
        self.revisions = ()
        dialog = self.show_dialog()
        dialog._select_revision(-1)
        self.assertEqual(dialog.revision_list.count(), 0)
        self.assertEqual(dialog.revision_list.currentRow(), -1)
        self.assertEqual(dialog.preview.toPlainText(), '')
        self.render.assert_not_called()

    def test_expiry_timer_rejects_and_clears_preview_at_deadline(self) -> None:
        """Keep a timed preview until its deadline, then remove its plaintext."""
        with patch('src.gui.common.message_revisions_dialog.time.time', return_value=99) as clock:
            dialog = self.show_dialog(delete_at=100)
            timer  = dialog.findChild(QTimer)
            assert timer is not None
            self.assertTrue(timer.isActive())
            self.assertEqual(timer.interval(), 250)
            timer.timeout.emit()
            self.assertTrue(dialog.isVisible())
            self.assertEqual(dialog.preview.toPlainText(), 'edited')

            clock.return_value = 100
            timer.timeout.emit()
            self.assertFalse(dialog.isVisible())
            self.assertEqual(dialog.result(), QDialog.DialogCode.Rejected)
            self.assertFalse(timer.isActive())
            self.assertEqual(dialog.preview.toPlainText(), '')
            self.assertEqual(dialog.revision_list.count(), 0)

    # noinspection PyProtectedMember
    def test_untimed_dialog_ignores_expiry_checks_and_close_button_clears_cached_content(self) -> None:
        """Leave untimed revisions visible until Close releases their cached plaintext."""
        dialog = self.show_dialog()
        with patch('src.gui.common.message_revisions_dialog.time.time') as clock:
            dialog._close_if_expired()
        clock.assert_not_called()
        self.assertTrue(dialog.isVisible())

        buttons = dialog.findChild(QDialogButtonBox)
        assert buttons is not None
        self.assertEqual([button.text() for button in buttons.buttons()], ['Close'])
        buttons.buttons()[0].click()
        self.assertFalse(dialog.isVisible())
        self.assertEqual(dialog.preview.toPlainText(), '')
        self.assertEqual(dialog.revision_list.count(), 0)
        self.assertEqual(dialog._revision_html, ())


if __name__ == '__main__':
    unittest.main()
