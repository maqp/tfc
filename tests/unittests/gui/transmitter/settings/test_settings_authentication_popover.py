"""Test literal privileged-change previews and password requests awaiting backend approval."""

import os
import unittest

from typing import cast

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLineEdit, QWidget

from src.common.statics import MAX_PASSWORD_INPUT_LENGTH
from src.gui.transmitter.settings.settings_authentication_popover import SettingsAuthenticationPopover
from src.gui.transmitter.settings.settings_models import SettingChangePreview


class TestSettingsAuthenticationPopover(unittest.TestCase):
    """Keep each displayed change associated with its old/new values until the owner authenticates."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for real password input and focus."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare distinct changes with markup-looking names and values."""
        self.owner = QWidget()
        self.owner.resize(800, 800)
        self.changes = (SettingChangePreview('<b>Group name</b>', 'Old group', '<i>New group</i>'),
                        SettingChangePreview('Message logging', 'Off', 'On'))
        self.popover = SettingsAuthenticationPopover(self.owner, self.changes)

    def tearDown(self) -> None:
        """Release the prompt and its preview widgets."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_changes_render_literal_names_and_correct_old_new_pairs(self) -> None:
        """Authentication must display exactly the captured change values rather than interpreted markup or swapped rows."""
        self.assertIs(self.popover.changes, self.changes)
        self.assertEqual(self.popover.windowTitle(), 'Authenticate setting changes')
        self.assertEqual(self.popover.password_input.echoMode(), QLineEdit.EchoMode.Password)
        self.assertTrue(self.popover.status_label.isHidden())
        for index, change in enumerate(self.changes):
            for label, expected in ((self.popover.change_names[index], change.name),
                                     (self.popover.previous_values[index], change.previous),
                                     (self.popover.new_values[index], change.new)):
                self.assertEqual(label.text(), expected)
                self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
                content = self.popover.changes_scroll.widget()
                self.assertIsNotNone(content)
                self.assertTrue(cast(QWidget, content).isAncestorOf(label))

    def test_empty_and_large_change_sets_keep_all_values_in_bounded_scroll_content(self) -> None:
        """The preview can contain no changes or many without dropping an old/new comparison."""
        empty = SettingsAuthenticationPopover(self.owner, ())
        self.assertEqual(empty.change_names, [])
        changes = tuple(SettingChangePreview(f'Setting {index}', f'Old {index}', f'New {index}') for index in range(20))
        large = SettingsAuthenticationPopover(self.owner, changes)
        self.assertLessEqual(large.changes_scroll.height(), 260)
        self.assertEqual([label.text() for label in large.change_names], [change.name for change in changes])
        self.assertEqual([label.text() for label in large.previous_values], [change.previous for change in changes])
        self.assertEqual([label.text() for label in large.new_values], [change.new for change in changes])

    def test_prompt_falls_back_to_its_size_hint_when_layout_has_no_height_for_width(self) -> None:
        """Use the size hint while keeping the prompt within the space below Save."""
        layout      = self.popover.layout()
        hint_height = self.popover.sizeHint().height()
        assert layout is not None
        self.assertFalse(layout.hasHeightForWidth())

        self.popover.fit_height()
        self.assertEqual(self.popover.height(), hint_height)

        available_height = hint_height - 20
        self.popover.move(0, self.owner.height() - 8 - available_height)
        self.popover.fit_height()
        self.assertEqual(self.popover.height(), available_height)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_error_retains_prompt_and_selects_password_for_retry(self) -> None:
        """A failed authentication remains visible without accepting or changing its captured preview."""
        self.owner.show()
        self.popover.show()
        self.app.processEvents()
        self.popover.password_input.setText('incorrect fixture password')
        accepted = QSignalSpy(self.popover.accepted)
        self.popover.show_error('<b>Invalid master password.</b>')
        self.assertEqual(self.popover.status_label.text(), '<b>Invalid master password.</b>')
        self.assertEqual(self.popover.status_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertFalse(self.popover.status_label.isHidden())
        self.assertTrue(self.popover.password_input.hasFocus())
        self.assertEqual(self.popover.password_input.selectedText(), 'incorrect fixture password')
        self.assertEqual(accepted.count(), 0)
        self.assertIs(self.popover.changes, self.changes)

    def test_cancel_never_requests_authentication(self) -> None:
        """Cancelling a prompt with an entered password emits rejection without submitting it."""
        submitted = QSignalSpy(self.popover.submitted)
        rejected = QSignalSpy(self.popover.rejected)
        self.popover.password_input.setText('fixture password')
        self.popover.cancel_button.click()
        self.assertEqual(submitted.count(), 0)
        self.assertEqual(rejected.count(), 1)

    def test_oversized_password_stays_editable_without_submission(self) -> None:
        """Reject excessive credentials locally and allow a valid-length retry."""
        submitted = QSignalSpy(self.popover.submitted)
        self.popover.password_input.setText('x' * (MAX_PASSWORD_INPUT_LENGTH + 1))
        self.popover.authenticate_button.click()
        self.assertEqual(submitted.count(), 0)
        self.assertEqual(self.popover.status_label.text(),
                         f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
        self.assertEqual(self.popover.password_input.selectedText(), 'x' * (MAX_PASSWORD_INPUT_LENGTH + 1))
        self.popover.password_input.setText('x' * MAX_PASSWORD_INPUT_LENGTH)
        self.popover.authenticate_button.click()
        self.assertEqual(submitted.count(), 1)
        self.assertEqual(submitted.at(0), ['x' * MAX_PASSWORD_INPUT_LENGTH])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_button_and_return_submit_exact_password_once_without_accepting(self) -> None:
        """Whitespace and an empty configured master password must reach the owner unchanged, awaiting its verdict."""
        submitted, accepted = QSignalSpy(self.popover.submitted), QSignalSpy(self.popover.accepted)
        self.popover.password_input.setText('  fixture password  ')
        self.popover.authenticate_button.click()
        self.assertEqual(submitted.count(), 1)
        self.assertEqual(submitted.at(0), ['  fixture password  '])
        self.popover.password_input.clear()
        QTest.keyClick(self.popover.password_input, Qt.Key.Key_Return)
        self.assertEqual(submitted.count(), 2)
        self.assertEqual(submitted.at(1), [''])
        self.assertEqual(accepted.count(), 0)
