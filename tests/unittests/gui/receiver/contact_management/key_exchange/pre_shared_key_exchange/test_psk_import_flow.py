"""Test contact-owned PSK import views, asynchronous selection changes and confirmation routing.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import tempfile
import unittest

from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QPushButton

from src.common.crypto.psk_printable import encode_printable_psk
from src.common.entities.window_uid import WindowUID
from src.common.statics import CompoundFieldLength, KexType
from src.gui.common.theme.colors import TEXT_CAUTION
from src.gui.common.widgets.dialogs import show_modeless_dialog
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange import psk_import_flow
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_backend import INVALID_PSK_PASSWORD_OR_FILE
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_dialogs import PSKImportPasswordPopover
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_models import ReceiverPSKImportDisplay
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from tests.factories import create_contact


class TestReceiverPSKImportFlow(unittest.TestCase):
    """Use real window controls and callbacks; mock backend operations, rendering and dialog presentation."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep one QApplication alive for modeless dialogs and deferred callbacks."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Provide the same remote Alice in two profiles plus Bob with a distinct identity."""
        self.window = ReceiverMainWindow()
        self.window.resize(1200, 800)
        self.window.show()
        self.app.processEvents()
        self.backend = Mock(spec=ReceiverBackend)
        self.window._backend = self.backend
        self.state = self.window._conversation_state
        self.pane = self.window._conversation_pane
        self.alice, self.family_alice, self.bob = [
            ConversationDisplay(str(WindowUID.for_contact(create_contact(nick, profile_name=profile))),
                                f'{profile} {nick}', 'contact', '', True, uses_psk=True, kex_type=KexType.PSK_PRINTOUT)
            for nick, profile in (('Alice', 'Work'), ('Alice', 'Family'), ('Bob', 'Work'))
        ]
        self.state.conversations_by_uid = {row.uid: row for row in (self.alice, self.family_alice, self.bob)}
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.notice      = patches.enter_context(patch.object(self.window, self.window.add_local_system_message.__name__))
        self.events      = patches.enter_context(patch.object(self.window, self.window.add_conversation_events.__name__))
        self.refresh     = patches.enter_context(patch.object(self.window, self.window.refresh_conversations.__name__,
                                                              side_effect=self.refresh_selection))
        self.show_dialog = patches.enter_context(patch.object(psk_import_flow,
                                                              show_modeless_dialog.__name__))

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'contact.psk'
        self.path.write_bytes(b'candidate file')
        self.printed = encode_printable_psk(bytes(i % 256 for i in range(CompoundFieldLength.PSK_FILE_SIZE)))
        self.select(self.alice)
        self.backend.import_contact_psk.side_effect = self.import_result
        self.backend.import_printed_contact_psk.side_effect = self.import_result

    def tearDown(self) -> None:
        """Run deferred focus/position callbacks before disposing of their parent widget graph."""
        self.app.processEvents()
        self.window._close_psk_import_popover()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select(self, conversation: ConversationDisplay) -> None:
        """Apply the selection at the main-window boundary without testing its unprocessed renderer."""
        self.state.active_uid = conversation.uid
        self.window._conversation_title.setText(conversation.name)

    def refresh_selection(self, uid, *, preserve_scroll) -> None:
        """Model the selection effect of the separate conversation refresh workflow."""
        self.assertTrue(preserve_scroll)
        if uid in self.state.conversations_by_uid:
            self.select(self.state.conversations_by_uid[uid])

    def import_result(self,
                      uid       : str,
                      _payload  : str,
                      _password : str,
                      ) -> ReceiverPSKImportDisplay:
        """Return the owning contact's identity for each composite contact UID."""
        row = self.state.conversations_by_uid[uid]
        return ReceiverPSKImportDisplay(uid, row.name)

    def open_password(self, conversation=None) -> PSKImportPasswordPopover:
        """Open the actual password surface for a chosen contact and file."""
        conversation = self.alice if conversation is None else conversation
        self.window._open_contact_psk_password_popover(conversation, str(self.path))
        self.app.processEvents()
        self.assertIsInstance(self.window._psk_import_popover, PSKImportPasswordPopover)
        return self.window._psk_import_popover

    def assert_result(self, conversation: ConversationDisplay) -> None:
        """Report the imported contact by name only in System Messages."""
        self.events.assert_not_called()
        self.notice.assert_called_with(f'Imported PSKs for {conversation.name}.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_password_surface_is_anchored_inside_host_and_repositioned_after_resize(self) -> None:
        """Password entry remains tied to the conversation header and within the page bounds."""
        self.window._position_psk_import_popover()
        popover = self.open_password()
        header = self.window._conversation_header
        expected = self.window.mapFromGlobal(header.mapToGlobal(QPoint(max(0, header.width() - 28), header.height())))
        self.assertEqual(self.window._psk_import_anchor_tip(), expected)
        self.assertIs(popover.parentWidget(), self.window)
        for size in ((1200, 800), (850, 650)):
            with self.subTest(size=size):
                self.window.resize(*size)
                self.app.processEvents()
                self.window._position_psk_import_popover()
                self.assertGreaterEqual(popover.x(), 8)
                self.assertGreaterEqual(popover.y(), 8)
                self.assertLessEqual(popover.x() + popover.width(), self.window.width() - 8)
                self.assertLessEqual(popover.y() + popover.height(), self.window.height() - 8)
        self.assertTrue(popover.isVisible())
        self.assertIs(QApplication.focusWidget(), popover._password)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_contact_without_import_medium_reports_notice_without_opening_input(self) -> None:
        """Keep an eligible PSK contact with no medium out of either import surface."""
        self.state.conversations_by_uid[self.alice.uid] = replace(self.alice, kex_type=KexType.HYBRID)
        self.window._open_contact_psk_import()
        self.notice.assert_called_once_with('Contact has no PSK import medium.')
        self.show_dialog.assert_not_called()
        self.assertIsNone(self.window._printed_psk_import_uid)
        self.assertIsNone(self.window._psk_import_popover)

    def test_stored_printout_type_opens_printed_view_and_cancel_returns_to_messages(self) -> None:
        """Stored exchange type opens printed entry directly; cancellation clears credentials and restores the title."""
        self.window.open_contact_psk_import_for_uid(self.alice.uid)
        self.app.processEvents()
        self.assertEqual(self.window._printed_psk_import_uid, self.alice.uid)
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.printed_psk_import)
        self.assertEqual(self.window._conversation_title.text(), f'Type the printed PSK from {self.alice.name}')
        self.show_dialog.assert_not_called()
        self.pane.printed_psk_import._psk_input.set_printed_psk_text(self.printed)
        self.pane.printed_psk_import._password.setText('secret')
        self.pane.printed_psk_import.cancel_requested.emit()
        self.assertIsNone(self.window._printed_psk_import_uid)
        self.assertEqual(self.pane.printed_psk_import.printed_psk, '')
        self.assertEqual(self.pane.printed_psk_import._password.text(), '')
        self.assertEqual(self.window._conversation_title.text(), self.alice.name)
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)
        self.backend.import_printed_contact_psk.assert_not_called()

    def test_opening_automatic_or_printed_view_rejects_password_surface_and_discards_previous_printed_input(self) -> None:
        """Import surfaces cannot keep credentials from a previous entry mode."""
        for open_view in (self.window._open_contact_psk_import, self.window._open_printed_psk_import_view):
            with self.subTest(view=open_view.__name__):
                popover = self.open_password()
                rejected = QSignalSpy(popover.rejected)
                self.pane.printed_psk_import._password.setText('previous secret')
                open_view()
                self.app.processEvents()
                self.assertEqual(rejected.count(), 1)
                self.assertIsNone(self.window._psk_import_popover)
                self.assertEqual(self.pane.printed_psk_import._password.text(), '')

    def test_replacing_popover_clears_old_owner_and_late_finish_cannot_clear_the_replacement(self) -> None:
        """The finished callback uses object identity so an old dialog cannot release a new owner's reference."""
        first = self.open_password()
        rejected = QSignalSpy(first.rejected)
        replacement = self.open_password(self.family_alice)
        self.assertEqual(rejected.count(), 1)
        self.assertIs(self.window._psk_import_popover, replacement)
        self.assertEqual(self.window._psk_import_uid, self.family_alice.uid)
        self.window._clear_psk_import_popover(first)
        self.assertIs(self.window._psk_import_popover, replacement)
        self.window._close_psk_import_popover()
        self.assertIsNone(self.window._psk_import_popover)
        self.assertIsNone(self.window._psk_import_uid)
        self.window._close_psk_import_popover()

    def test_sync_keeps_owned_views_open_and_selection_change_closes_them_and_clears_sensitive_input(self) -> None:
        """Alice's PSK credentials cannot remain under Family Alice's header, despite identical remote identities."""
        self.window._open_printed_psk_import_view()
        self.app.processEvents()
        self.window._sync_psk_import_popover()
        self.assertEqual(self.window._printed_psk_import_uid, self.alice.uid)
        self.pane.printed_psk_import._password.setText('secret')
        popover = self.open_password()
        self.window._sync_psk_import_popover(self.alice)
        self.assertIs(self.window._psk_import_popover, popover)
        self.select(self.family_alice)
        self.window._sync_psk_import_popover()
        self.assertIsNone(self.window._printed_psk_import_uid)
        self.assertIsNone(self.window._psk_import_popover)
        self.assertEqual(self.pane.printed_psk_import._password.text(), '')
        self.assertEqual(self.window._conversation_title.text(), self.family_alice.name)
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)

    def test_sync_closes_views_when_contact_is_removed_changes_key_method_or_becomes_imported(self) -> None:
        """UID equality alone cannot keep an import view open after eligibility changes."""
        for replacement in (None, replace(self.alice, kind='group'), replace(self.alice, uses_psk=False),
                             replace(self.alice, psk_available=True)):
            with self.subTest(replacement=replacement):
                self.state.conversations_by_uid[self.alice.uid] = self.alice
                self.select(self.alice)
                self.window._open_printed_psk_import_view()
                self.open_password()
                if replacement is None:
                    del self.state.conversations_by_uid[self.alice.uid]
                else:
                    self.state.conversations_by_uid[self.alice.uid] = replacement
                self.window._sync_psk_import_popover()
                self.assertIsNone(self.window._printed_psk_import_uid)
                self.assertIsNone(self.window._psk_import_popover)
                self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)
        self.assertFalse(self.window._psk_import_view_belongs_to(self.alice, None))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_explicit_uid_selects_requested_contact_and_deferred_open_stays_bound_to_it(self) -> None:
        """Opening Bob's import performs one selection refresh and binds the printed form to Bob."""
        self.window.open_contact_psk_import_for_uid(self.bob.uid)
        self.refresh.assert_called_once_with(self.bob.uid, preserve_scroll=True)
        self.app.processEvents()
        self.assertEqual(self.window._printed_psk_import_uid, self.bob.uid)
        self.assertNotEqual(self.window._printed_psk_import_uid, self.alice.uid)
        self.refresh.reset_mock()
        self.window.open_contact_psk_import_for_uid(self.bob.uid)
        self.app.processEvents()
        self.refresh.assert_not_called()

    def test_selection_change_before_deferred_open_does_not_open_import_for_another_contact(self) -> None:
        """A queued Alice action must not silently become a Family Alice action."""
        self.window.open_contact_psk_import_for_uid(self.alice.uid)
        self.select(self.family_alice)
        self.app.processEvents()
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)

    def test_explicit_uid_requires_backend_and_refreshes_missing_rows_before_reporting_absence(self) -> None:
        """A missing backend or contact cannot produce an import view for a different active row."""
        self.window._backend = None
        self.window.open_contact_psk_import_for_uid(self.bob.uid)
        self.notice.assert_called_once_with('Receiver backend is not ready.')
        self.refresh.assert_not_called()
        self.window._backend = self.backend
        self.window.open_contact_psk_import_for_uid('missing')
        self.refresh.assert_called_once_with('missing', preserve_scroll=True)
        self.notice.assert_called_with('Select a contact before importing a PSK file.')

    def test_import_entry_requires_an_eligible_active_contact(self) -> None:
        """Empty/system/group selections, non-PSK contacts and already imported PSKs cannot open entry surfaces."""
        cases = ((None, None, 'Select a contact before importing a PSK.'),
                 (SYSTEM_LOG_UID, None, 'Select a contact before importing a PSK.'),
                 ('missing', None, 'Select a contact before importing a PSK.'),
                 (self.alice.uid, replace(self.alice, kind='group'), 'Select a contact before importing a PSK.'),
                 (self.alice.uid, replace(self.alice, uses_psk=False), f"Contact '{self.alice.name}' does not use PSK."),
                 (self.alice.uid, replace(self.alice, psk_available=True),
                  f"Contact PSK for '{self.alice.name}' has already been imported."))
        for uid, row, notice in cases:
            with self.subTest(selection=uid, row=row):
                self.state.active_uid = uid
                if row is not None:
                    self.state.conversations_by_uid[uid] = row
                for open_view in (self.window._open_contact_psk_import, self.window._open_contact_psk_file_dialog,
                                  self.window._open_printed_psk_import_view):
                    open_view()
                    self.notice.assert_called_with(notice)
                self.assertIsNone(self.window._printed_psk_import_uid)
                self.show_dialog.assert_not_called()
        self.window._backend = None
        self.assertIsNone(self.window._active_contact_for_psk_import())
        self.notice.assert_called_with('Receiver backend is not ready.')

    def test_stored_thumb_drive_type_uses_existing_file_picker_and_captured_owner_for_password_and_import(self) -> None:
        """The real file-dialog callback and popover signal send the selected file/password to Family Alice only."""
        self.select(self.family_alice)
        self.state.conversations_by_uid[self.family_alice.uid] = replace(
            self.family_alice, kex_type=KexType.PSK_THUMB_DRIVE)
        self.window.open_contact_psk_import_for_uid(self.family_alice.uid)
        self.app.processEvents()
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)
        self.show_dialog.assert_called_once()
        owner, dialog = self.show_dialog.call_args.args
        self.assertIs(owner, self.window)
        self.assertIs(dialog.parentWidget(), self.window)
        self.assertEqual(dialog.fileMode(), QFileDialog.FileMode.ExistingFile)
        self.assertIn('All files (*)', dialog.nameFilters())
        dialog.selectFile(str(self.path))
        dialog.accepted.emit()
        self.app.processEvents()
        popover = cast(PSKImportPasswordPopover, self.window._psk_import_popover)
        self.assertEqual(self.window._psk_import_uid, self.family_alice.uid)
        accepted = QSignalSpy(popover.accepted)
        popover._password.setText(' password with spaces ')
        ok = next(button for button in popover.findChildren(QPushButton) if button.text() == 'OK')
        QTest.mouseClick(ok, Qt.MouseButton.LeftButton)
        self.backend.import_contact_psk.assert_called_once_with(self.family_alice.uid, str(self.path), ' password with spaces ')
        self.assertEqual(accepted.count(), 1)
        self.assertIsNone(self.window._psk_import_popover)
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)
        self.assert_result(self.family_alice)

    def test_file_dialog_rejection_and_empty_selection_report_cancellation_without_import(self) -> None:
        """Cancellation does not manufacture a password surface or a backend operation."""
        self.window._open_contact_psk_file_dialog()
        dialog = self.show_dialog.call_args.args[1]
        dialog.rejected.emit()
        self.notice.assert_called_with('Contact PSK import canceled.')
        self.assertEqual(dialog.selectedFiles(), [])
        dialog.accepted.emit()
        self.notice.assert_called_with('Contact PSK import canceled.')
        self.assertIsNone(self.window._psk_import_popover)
        self.backend.import_contact_psk.assert_not_called()

    def test_late_file_selection_does_not_open_old_contact_password_under_new_contact_header(self) -> None:
        """Modeless file selection must recheck both ownership and current PSK eligibility."""
        for replacement in (self.family_alice, replace(self.alice, psk_available=True)):
            with self.subTest(replacement=replacement):
                self.state.conversations_by_uid[self.alice.uid] = self.alice
                self.select(self.alice)
                self.window._open_contact_psk_file_dialog()
                dialog = self.show_dialog.call_args.args[1]
                dialog.selectFile(str(self.path))
                self.state.conversations_by_uid[replacement.uid] = replacement
                self.select(replacement)
                self.window._sync_psk_import_popover()
                dialog.accepted.emit()
                self.app.processEvents()
                self.assertIsNone(self.window._psk_import_popover)
                self.backend.import_contact_psk.assert_not_called()

    def test_closing_file_picker_releases_owner_unless_password_entry_is_open(self) -> None:
        """Keep the selected contact bound to password entry after its file picker finishes."""
        self.window._open_contact_psk_file_dialog()
        first = self.window._psk_import_file_dialog
        self.window._open_contact_psk_file_dialog()
        current = self.window._psk_import_file_dialog
        self.assertIsNotNone(first)
        self.assertIsNotNone(current)
        assert first is not None and current is not None

        first.finished.emit(0)
        self.assertIs(self.window._psk_import_file_dialog, current)
        self.assertEqual(self.window._psk_import_uid, self.alice.uid)
        current.finished.emit(0)
        self.assertIsNone(self.window._psk_import_file_dialog)
        self.assertIsNone(self.window._psk_import_uid)

        self.window._open_contact_psk_file_dialog()
        selected = self.window._psk_import_file_dialog
        self.assertIsNotNone(selected)
        assert selected is not None
        selected.selectFile(str(self.path))
        selected.accepted.emit()
        popover = self.window._psk_import_popover
        self.assertIsNotNone(popover)
        selected.finished.emit(1)
        self.assertIsNone(self.window._psk_import_file_dialog)
        self.assertIs(self.window._psk_import_popover, popover)
        self.assertEqual(self.window._psk_import_uid, self.alice.uid)
        self.backend.import_contact_psk.assert_not_called()

    def test_file_import_backend_errors_retain_surface_and_use_caution_only_for_authentication_failure(self) -> None:
        """Wrong passwords permit retry with a security warning; other failures remain ordinary feedback."""
        popover = self.open_password()
        accepted = QSignalSpy(popover.accepted)
        popover._password.setText('incorrect')
        for message in (INVALID_PSK_PASSWORD_OR_FILE, 'Selected file is unavailable.'):
            with self.subTest(message=message):
                self.backend.import_contact_psk.side_effect = RuntimeError(message)
                popover.import_requested.emit()
                self.assertEqual(popover._status.text(), message)
                self.assertEqual(TEXT_CAUTION in popover._status.styleSheet(), message == INVALID_PSK_PASSWORD_OR_FILE)
                self.assertIs(QApplication.focusWidget(), popover._password)
                self.assertIs(self.window._psk_import_popover, popover)
                self.assertEqual(accepted.count(), 0)
                self.events.assert_not_called()
        self.window._backend = None
        popover.import_requested.emit()
        self.assertEqual(popover._status.text(), 'Receiver backend is not ready.')
        self.assertEqual(self.backend.import_contact_psk.call_count, 2)

    def test_printed_import_signal_uses_bound_contact_and_clears_credentials_only_after_success(self) -> None:
        """Valid printed entry imports Bob once, routes the import result and clears the completed view."""
        self.select(self.bob)
        self.window._open_printed_psk_import_view()
        self.app.processEvents()
        self.pane.printed_psk_import._psk_input.set_printed_psk_text(self.printed)
        self.pane.printed_psk_import._password.setText(' secret ')
        QTest.mouseClick(self.pane.printed_psk_import._import_button, Qt.MouseButton.LeftButton)
        self.backend.import_printed_contact_psk.assert_called_once_with(self.bob.uid, self.printed, ' secret ')
        self.assertIsNone(self.window._printed_psk_import_uid)
        self.assertEqual(self.pane.printed_psk_import.printed_psk, '')
        self.assertEqual(self.pane.printed_psk_import._password.text(), '')
        self.assertIs(self.pane.body_stack.currentWidget(), self.pane.messages)
        self.assert_result(self.bob)

    def test_printed_import_backend_errors_preserve_credentials_and_warning_meaning(self) -> None:
        """Authentication and backend failures leave printed entry available for correction without claiming success."""
        self.window._open_printed_psk_import_view()
        self.app.processEvents()
        self.pane.printed_psk_import._psk_input.set_printed_psk_text(self.printed)
        self.pane.printed_psk_import._password.setText('incorrect')
        for message in (INVALID_PSK_PASSWORD_OR_FILE, 'Contact no longer exists.'):
            with self.subTest(message=message):
                self.backend.import_printed_contact_psk.side_effect = RuntimeError(message)
                self.pane.printed_psk_import._request_import()
                self.assertEqual(self.pane.printed_psk_import._status.text(), message)
                self.assertEqual(TEXT_CAUTION in self.pane.printed_psk_import._status.styleSheet(),
                                 message == INVALID_PSK_PASSWORD_OR_FILE)
                self.assertIs(QApplication.focusWidget(), self.pane.printed_psk_import._password)
                self.assertEqual(self.pane.printed_psk_import.printed_psk, self.printed)
                self.events.assert_not_called()
        self.window._backend = None
        self.pane.printed_psk_import._request_import()
        self.assertEqual(self.pane.printed_psk_import._status.text(), 'Receiver backend is not ready.')
        self.assertEqual(self.backend.import_printed_contact_psk.call_count, 2)

    def test_printed_import_without_open_owner_cannot_fall_back_to_new_active_contact(self) -> None:
        """A late printed-import signal after closure cannot import earlier credentials for another contact."""
        self.window._open_printed_psk_import_view()
        self.select(self.family_alice)
        self.window._sync_psk_import_popover()
        self.pane.printed_psk_import.import_requested.emit(self.printed, 'old secret')
        self.backend.import_printed_contact_psk.assert_not_called()
        self.assertEqual(self.pane.printed_psk_import._status.text(), 'Select a contact before importing a printed PSK.')
        self.events.assert_not_called()

    def test_import_notice_uses_backend_returned_name_even_if_another_conversation_is_selected(self) -> None:
        """Report the backend-confirmed contact instead of the current GUI selection."""
        self.select(self.family_alice)
        self.window._finish_contact_psk_import(ReceiverPSKImportDisplay(self.alice.uid, self.alice.name))
        self.assert_result(self.alice)
        self.assertEqual(self.state.active_uid, self.family_alice.uid)


if __name__ == '__main__':
    unittest.main()
