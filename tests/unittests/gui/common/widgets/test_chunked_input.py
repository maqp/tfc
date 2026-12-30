"""Test chunk layout, deterministic edits, navigation, and paste boundaries.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from typing import cast
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QContextMenuEvent, QValidator
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QMenu, QWidget
from shiboken6 import isValid

from src.gui.common.widgets.chunked_input import ChunkBoxBase, ChunkGridInput
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddressChunkInput


class TestChunkedInput(unittest.TestCase):
    """Exercise the shared input grid with real fields and an address filter."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one GUI application alive for keyboard and clipboard operations."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a short grid and save the clipboard for restoration."""
        self.owner = QWidget()
        self.grid = ChunkGridInput(3, 2, parent=self.owner)
        self.grid.rebuild_fields(chunk_count=3, validator_pattern='[a-zA-Z0-9]{0,3}')
        self.addCleanup(self.cleanup_widgets)
        clipboard_text = QApplication.clipboard().text()
        self.addCleanup(QApplication.clipboard().setText, clipboard_text)

    def cleanup_widgets(self) -> None:
        """Delete grid widgets and flush deferred destruction deterministically."""
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def show_grid(self) -> None:
        """Activate the owner before testing focus transfers."""
        self.owner.show()
        self.owner.activateWindow()
        self.assertTrue(QTest.qWaitForWindowActive(self.owner))
        self.grid.focus_first_chunk()
        self.assertTrue(self.grid._fields[0].hasFocus())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_grid_layout_keeps_labels_bound_to_their_chunk(self) -> None:
        """Associate sequential labels with fields across both rows and columns."""
        grid = ChunkGridInput(3, 2, margins=(1, 2, 3, 4), horizontal_spacing=12,
                              vertical_spacing=14, parent=self.owner)
        grid.rebuild_fields(chunk_count=3, validator_pattern='[0-9]{0,3}')
        layout = grid._layout
        self.assertEqual(layout.getContentsMargins(), (1, 2, 3, 4))
        self.assertEqual(layout.horizontalSpacing(), 12)
        self.assertEqual(layout.verticalSpacing(), 14)
        for index, label_text in enumerate(('A', 'B', 'C')):
            with self.subTest(index=index):
                row, column = (index // 2) * 2, index % 2
                label = layout.itemAtPosition(row, column).widget()
                self.assertIsInstance(label, QLabel)
                self.assertEqual(label.text(), label_text)
                self.assertEqual(label.objectName(), 'mutedLabel')
                self.assertEqual(label.alignment(), Qt.AlignmentFlag.AlignCenter)
                self.assertIs(layout.itemAtPosition(row + 1, column).widget(), grid._fields[index])
                result = cast(tuple[QValidator.State, str, int], grid._fields[index].validator().validate('1234', 0))
                self.assertEqual(result[0], QValidator.State.Invalid)
                self.assertEqual(layout.columnStretch(column), 1)

    def test_custom_labels_and_spreadsheet_labels_preserve_order(self) -> None:
        """Custom chunk identifiers and labels beyond Z must map to the right field."""
        self.grid.rebuild_fields(chunk_count=2, validator_pattern='[0-9]{0,3}', labels=('Key', 'Checksum'))
        self.assertEqual([self.grid._layout.itemAtPosition(0, column).widget().text() for column in range(2)],
                         ['Key', 'Checksum'])
        self.grid.rebuild_fields(chunk_count=28, validator_pattern='[0-9]{0,3}')
        labels = self.grid.findChildren(QLabel)
        self.assertEqual([label.text() for label in labels[-3:]], ['Z', 'AA', 'AB'])

    def test_invalid_label_count_leaves_existing_input_intact(self) -> None:
        """Reject inconsistent layout metadata before deleting any current input."""
        self.grid.set_chunk_text('abcdefghi', emit_changed=False)
        fields = self.grid._fields.copy()
        with self.assertRaisesRegex(ValueError, '^chunk label count must match chunk count$'):
            self.grid.rebuild_fields(chunk_count=3, validator_pattern='[a-z]{0,3}', labels=('A',))
        self.assertEqual(self.grid._fields, fields)
        self.assertEqual(self.grid.chunk_text(), 'abcdefghi')

    def test_rebuild_replaces_and_deletes_old_fields_without_emitting_input(self) -> None:
        """Changing grid shape must not retain stale values or duplicate field connections."""
        self.grid.set_chunk_text('abcdefghi', emit_changed=False)
        old_fields = self.grid._fields.copy()
        changed = QSignalSpy(self.grid.text_changed)
        self.grid.rebuild_fields(chunk_count=2, validator_pattern='[a-z]{0,3}')
        self.assertEqual(self.grid.chunk_text(), '')
        self.assertEqual(self.grid._layout.count(), 4)
        self.assertEqual(changed.count(), 0)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertTrue(all(not isValid(field) for field in old_fields))
        QTest.keyClicks(self.grid._fields[1], 'z')
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), ['z'])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_programmatic_replacement_emits_one_complete_value_and_clears_stale_chunks(self) -> None:
        """Replacing a long value with a short one must clear every trailing field."""
        changed = QSignalSpy(self.grid.text_changed)
        self.grid.set_chunk_text('abcdefghiEXTRA')
        self.assertEqual([field.text() for field in self.grid._fields], ['abc', 'def', 'ghi'])
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), ['abcdefghi'])
        self.grid.set_chunk_text('xy')
        self.assertEqual([field.text() for field in self.grid._fields], ['xy', '', ''])
        self.assertEqual(changed.count(), 2)
        self.assertEqual(changed.at(1), ['xy'])

    def test_silent_programmatic_set_and_clear_emit_no_signals(self) -> None:
        """Restoring cached input can bypass both user edits and aggregate notifications."""
        changed = QSignalSpy(self.grid.text_changed)
        field_changes = [QSignalSpy(field.textChanged) for field in self.grid._fields]
        self.grid.set_chunk_text('abcdefghi', emit_changed=False, filter_input=False)
        self.assertEqual(self.grid.chunk_text(), 'abcdefghi')
        self.grid.clear_chunks(emit_changed=False)
        self.assertEqual(self.grid.chunk_text(), '')
        self.assertEqual(changed.count(), 0)
        self.assertEqual([spy.count() for spy in field_changes], [0, 0, 0])

    def test_clear_emits_only_one_empty_value(self) -> None:
        """Clear the whole value without emitting partially cleared intermediate values."""
        self.grid.set_chunk_text('abcdefghi', emit_changed=False)
        changed = QSignalSpy(self.grid.text_changed)
        self.grid.clear_chunks()
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), [''])
        self.assertEqual([field.text() for field in self.grid._fields], ['', '', ''])

    def test_programmatic_updates_preserve_preexisting_signal_blocks(self) -> None:
        """A bulk update must not undo a caller's explicit field signal block."""
        first = self.grid._fields[0]
        first.blockSignals(True)
        self.grid.set_chunk_text('abcdefghi', emit_changed=False)
        self.assertTrue(first.signalsBlocked())
        self.assertFalse(self.grid._fields[1].signalsBlocked())
        self.grid.clear_chunks(emit_changed=False)
        self.assertTrue(first.signalsBlocked())
        first.blockSignals(False)

    def test_empty_grid_can_be_focused_and_cleared(self) -> None:
        """An empty grid is supported during construction and rebuild."""
        grid = ChunkGridInput(3, 2, parent=self.owner)
        grid.focus_first_chunk()
        self.assertEqual(grid.chunk_text(), '')
        grid.set_chunk_text('ignored', emit_changed=False)
        grid.clear_chunks(emit_changed=False)
        self.assertEqual(grid.chunk_text(), '')

    def test_editing_full_chunks_advances_to_the_correct_next_field(self) -> None:
        """Each captured field index must select its own successor, including the last field."""
        self.grid.set_chunk_text('abcdefghi', emit_changed=False)
        self.show_grid()
        changed = QSignalSpy(self.grid.text_changed)
        for index in (0, 1):
            field = self.grid._fields[index]
            field.selectAll()
            QTest.keyClicks(field, 'XYZ')
            self.assertTrue(self.grid._fields[index + 1].hasFocus())
            self.assertEqual(self.grid._fields[index + 1].selectedText(), ('def', 'ghi')[index])
        last = self.grid._fields[2]
        QTest.keyClicks(last, '123')
        self.assertTrue(last.hasFocus())
        self.assertEqual(self.grid.chunk_text(), 'XYZXYZ123')
        self.assertEqual(changed.count(), 9)
        self.assertEqual(changed.at(8), ['XYZXYZ123'])

    def test_backspace_at_empty_field_edits_only_its_predecessor(self) -> None:
        """Backspace from C must shorten B and preserve A, then navigate to B."""
        self.grid.set_chunk_text('abcdef', emit_changed=False)
        self.show_grid()
        first, second, third = self.grid._fields
        third.setFocus()
        changed = QSignalSpy(self.grid.text_changed)
        QTest.keyClick(third, Qt.Key.Key_Backspace)
        self.assertEqual([field.text() for field in self.grid._fields], ['abc', 'de', ''])
        self.assertTrue(second.hasFocus())
        self.assertEqual(second.cursorPosition(), 2)
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), ['abcde'])
        first.clear()
        second.clear()
        changed = QSignalSpy(self.grid.text_changed)
        third.setFocus()
        QTest.keyClick(third, Qt.Key.Key_Backspace)
        self.assertTrue(second.hasFocus())
        self.assertEqual(second.cursorPosition(), 0)
        self.assertEqual(changed.count(), 0)
        first.setFocus()
        QTest.keyClick(first, Qt.Key.Key_Backspace)
        self.assertTrue(first.hasFocus())
        self.assertEqual(changed.count(), 0)

    def test_backspace_inside_nonempty_field_retains_normal_editing(self) -> None:
        """Nonempty backspace must edit the current field rather than its predecessor."""
        self.grid.set_chunk_text('abcdefghi', emit_changed=False)
        changed = QSignalSpy(self.grid.text_changed)
        second = self.grid._fields[1]
        second.setCursorPosition(3)
        QTest.keyClick(second, Qt.Key.Key_Backspace)
        self.assertEqual([field.text() for field in self.grid._fields], ['abc', 'de', 'ghi'])
        self.assertEqual(changed.count(), 1)
        self.assertEqual(changed.at(0), ['abcdeghi'])

    def test_address_filter_handles_user_edits_and_bulk_updates(self) -> None:
        """Filter address text without reporting duplicate edits."""
        address = AddressChunkInput()
        address.setParent(self.owner)
        changed = QSignalSpy(address.text_changed)
        QTest.keyClicks(address._fields[1], 'Ab2')
        self.assertEqual(address._fields[1].text(), 'ab2')
        self.assertEqual(changed.count(), 3)
        self.assertEqual(changed.at(2), ['ab2'])
        address.set_chunk_text('A' * 56)
        self.assertEqual(address.chunk_text(), 'a' * 56)
        self.assertEqual(changed.count(), 4)
        address.set_chunk_text('B' * 56, filter_input=False)
        self.assertEqual(address.chunk_text(), 'B' * 56)
        self.assertEqual(changed.count(), 5)

    def test_standalone_box_accepts_local_paste_when_whole_value_mode_is_disabled(self) -> None:
        """Reject overlong local paste without accepting a clipped chunk."""
        box = ChunkBoxBase(3, parent=self.owner)
        QApplication.clipboard().setText('abcdef')
        requested = QSignalSpy(box.full_text_paste_requested)
        box.paste()
        self.assertEqual(box.text(), '')
        box.clear()
        QTest.keyClick(box, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(box.text(), '')
        self.assertEqual(requested.count(), 0)

    def test_whole_value_paste_rejects_text_over_the_configured_limit(self) -> None:
        """Report an oversized paste and forward a value exactly at the limit."""
        box = ChunkBoxBase(3, parent=self.owner, max_paste_length=6)
        box.setText('abc')
        box.set_full_text_paste_enabled(True)
        rejected  = QSignalSpy(box.inputRejected)
        requested = QSignalSpy(box.full_text_paste_requested)

        QApplication.clipboard().setText('abcdefg')
        QTest.keyClick(box, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(rejected.count(), 1)
        self.assertEqual(requested.count(), 0)
        self.assertEqual(box.text(), 'abc')

        QApplication.clipboard().setText('abcdef')
        QTest.keyClick(box, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(rejected.count(), 1)
        self.assertEqual(requested.count(), 1)
        self.assertEqual(requested.at(0), ['abcdef'])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_whole_value_paste_routes_once_from_any_field_to_own_grid(self) -> None:
        """Clipboard import requests carry the full value to the originating grid only."""
        other = ChunkGridInput(3, 2, parent=self.owner)
        other.rebuild_fields(chunk_count=2, validator_pattern='[a-z]{0,3}')
        import_text = Mock()
        other_import = Mock()
        self.grid.full_text_paste_requested.connect(import_text)
        other.full_text_paste_requested.connect(other_import)
        changed = QSignalSpy(self.grid.text_changed)
        QApplication.clipboard().setText('abcdefghi')
        first = self.grid._fields[0]
        first.paste()
        import_text.assert_called_once_with('abcdefghi')
        import_text.reset_mock()
        QTest.keyClick(first, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        import_text.assert_called_once_with('abcdefghi')
        other_import.assert_not_called()
        self.assertEqual(self.grid.chunk_text(), '')
        self.assertEqual(changed.count(), 0)
        second = self.grid._fields[1]
        import_text.reset_mock()
        second.paste()
        self.assertEqual(second.text(), '')
        import_text.assert_called_once_with('abcdefghi')

        # Exercise the actual Qt menu: its native Paste action bypasses Python's paste override.
        import_text.reset_mock()
        event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, QPoint(), first.mapToGlobal(QPoint()))
        QApplication.sendEvent(first, event)
        menu = first.findChild(QMenu)
        assert menu is not None
        next(action for action in menu.actions() if action.objectName() == 'edit-paste').trigger()
        menu.close()
        import_text.assert_called_once_with('abcdefghi')
        self.assertEqual(self.grid.chunk_text(), '')

        # Completed key fields must not forward clipboard input after becoming read-only.
        import_text.reset_mock()
        first.setReadOnly(True)
        first.paste()
        QTest.keyClick(first, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
        import_text.assert_not_called()

    def test_paste_permission_changes_apply_to_existing_and_rebuilt_fields(self) -> None:
        """Enabling whole-value import affects every field, even after a rebuild."""
        requested = QSignalSpy(self.grid.full_text_paste_requested)
        QApplication.clipboard().setText('abcdefghi')
        self.grid.set_full_text_paste_enabled(False)
        self.grid._fields[0].paste()
        self.assertEqual(self.grid._fields[0].text(), '')
        self.assertEqual(requested.count(), 0)
        self.grid.set_full_text_paste_enabled(True)
        self.grid._fields[0].paste()
        self.assertEqual(requested.count(), 1)
        self.grid.rebuild_fields(chunk_count=2, validator_pattern='[a-z]{0,3}')
        self.grid._fields[0].paste()
        self.grid._fields[1].paste()
        self.assertEqual(requested.count(), 3)
        self.assertEqual(requested.at(1), ['abcdefghi'])
        self.assertEqual([field.text() for field in self.grid._fields], ['', ''])


if __name__ == '__main__':
    unittest.main()
