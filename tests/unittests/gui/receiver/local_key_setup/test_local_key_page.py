"""Test Receiver local-key page validation, clipboard disposal and authenticated setup transitions.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication

from src.common.crypto.keys.keys_symmetric import LocalKeyProtectionKey
from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import LOCAL_KEY_CHECKSUM_ERROR, LOCAL_KEY_CLIPBOARD_ERROR, STATUS_STYLE, WARNING_STATUS_STYLE
from src.gui.receiver.local_key_setup.local_key_page import LocalKeySetupPage


class TestLocalKeySetupPage(unittest.TestCase):
    """Exercise real chunks, controls and signals at the authenticated backend boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a QApplication for the page's widgets and clipboard."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare a backend that accepts one distinct LKPK and returns its confirmation code."""
        self.backend = Mock(spec=ReceiverBackend)
        self.backend.settings = Mock(local_testing_mode=False, qubes=False)
        self.backend.cache_newer_pending_local_key_datagram.return_value = False
        self.backend.has_local_key_setup_completion.return_value = False
        self.backend.import_local_key.return_value = 'a5'
        self.backend.local_key_db = Mock(lkpk_hash=LKPKHash(b'L' * 32))
        self.encoded = LocalKeyProtectionKey(b'\x33' * 32).to_base10()
        self.page = LocalKeySetupPage()
        self.page.resize(1100, 700)
        self.page.show()
        self.app.processEvents()
        self.completed = QSignalSpy(self.page.completed)
        self.cancelled = QSignalSpy(self.page.cancelled)

    def tearDown(self) -> None:
        """Stop polling and dispose of the page and any remaining clipboard text."""
        self.page._completion_timer.stop()
        QApplication.clipboard().clear()
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def start(self, *, allow_cancel=False, local_testing=False) -> None:
        """Start a setup and stop automatic ticks so each backend event is explicit."""
        self.backend.settings.local_testing_mode = local_testing
        self.page.start_setup(self.backend, allow_cancel=allow_cancel)
        self.assertTrue(self.page._completion_timer.isActive())
        self.page._completion_timer.stop()
        self.app.processEvents()

    def paste(self, value: str) -> None:
        """Paste through field A, which forwards the whole LKPK to page validation."""
        QApplication.clipboard().setText(value)
        self.page._key_input._fields[0].paste()
        self.app.processEvents()
        self.assertEqual(QApplication.clipboard().text(), '')

    def assert_waiting(self) -> None:
        """Unaccepted input cannot reveal a code, freeze entry or emit workflow completion."""
        self.assertTrue(self.page._success_panel.isHidden())
        self.assertEqual(self.page._confirmation_code.text(), '')
        self.assertTrue(self.page._contrast_slider.isEnabled())
        self.assertTrue(all(not box.isReadOnly() for box in self.page._key_input._fields))
        self.assertEqual(self.completed.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_page_hides_confirmation_and_cancel_and_does_not_poll_backend(self) -> None:
        """No credential acceptance or backend work occurs while constructing the page."""
        self.assertEqual(self.page.minimumWidth(), 1066)
        self.assertEqual(self.page._completion_timer.interval(), 100)
        self.assertFalse(self.page._completion_timer.isActive())
        self.assertEqual((self.page._contrast_slider.minimum(), self.page._contrast_slider.maximum()), (0, 100))
        self.assertTrue(self.page._cancel_button.isHidden())
        self.assertEqual(self.page._status.textFormat(), Qt.TextFormat.PlainText)
        self.assert_waiting()
        self.backend.assert_not_called()
        self.assertEqual(self.backend.method_calls, [])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_slider_changes_all_chunk_contrasts_and_status_markup_stays_literal(self) -> None:
        """Contrast is user-controlled and backend-supplied feedback cannot introduce rich-text presentation."""
        self.page._contrast_slider.setValue(65)
        self.assertTrue(all(box._contrast_value == 65 for box in self.page._key_input._boxes))
        self.page._set_status('<b>Not authenticated</b>', warning=True)
        self.assertEqual(self.page._status.text(), '<b>Not authenticated</b>')
        self.assertEqual(self.page._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.page._status.styleSheet(), WARNING_STATUS_STYLE)
        self.page._set_status('Waiting')
        self.assertEqual(self.page._status.styleSheet(), STATUS_STYLE)

    def test_keypad_clicks_enter_displayed_digits_and_backspace_without_importing(self) -> None:
        """Enter the currently displayed digits across chunks and erase through the keypad."""
        self.start()
        entered = ''
        button  = self.page._digit_buttons[0]
        for _ in range(4):
            entered += button.text()
            QTest.mouseClick(button, Qt.MouseButton.LeftButton)
            self.assertEqual(self.page._key_input.key_text(), entered)
            self.assertCountEqual([digit.text() for digit in self.page._digit_buttons], '0123456789')

        QTest.mouseClick(self.page._backspace_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.page._key_input.key_text(), entered[:-1])
        self.backend.import_local_key.assert_not_called()
        self.assert_waiting()

    def test_invalid_pastes_clear_clipboard_and_never_request_import(self) -> None:
        """Length, alphabet, checksum and nonzero-key validation all precede backend import."""
        self.start(local_testing=True)
        damaged  = self.encoded[:-1] + ('1' if self.encoded[-1] != '1' else '2')
        zero_key = LocalKeyProtectionKey(bytes(32), allow_zero_key=True).to_base10()
        for value in ('short', 'a' * 87, '9' * 87, damaged, zero_key):
            with self.subTest(clipboard=value):
                self.paste(value)
                self.assertEqual(self.page._status.text(), LOCAL_KEY_CLIPBOARD_ERROR)
                self.assertEqual(self.page._status.styleSheet(), WARNING_STATUS_STYLE)
                self.assertIs(QApplication.focusWidget(), self.page._key_input._fields[0])
                self.backend.import_local_key.assert_not_called()
                self.backend.cache_newer_pending_local_key_datagram.assert_not_called()
                self.assert_waiting()

    def test_valid_paste_strips_whitespace_clears_clipboard_and_imports_once(self) -> None:
        """The local-testing paste path supplies exactly the entered LKPK, then locks accepted chunks."""
        self.start(local_testing=True)
        self.paste(' \n' + self.encoded[:21] + ' ' + self.encoded[21:] + '\t')
        self.backend.import_local_key.assert_called_once_with(self.encoded)
        self.backend.cache_newer_pending_local_key_datagram.assert_called_once_with()
        self.assertEqual(self.page._key_input.key_text(), self.encoded)
        self.assertEqual(self.page._confirmation_code.text(), 'a5')
        self.assertFalse(self.page._success_panel.isHidden())
        self.assertTrue(all(box.isReadOnly() for box in self.page._key_input._fields))
        self.assertFalse(self.page._contrast_slider.isEnabled())
        self.assertTrue(self.page._contrast_slider_row.isHidden())
        self.assertEqual(self.page._contrast_slider.value(), 0)
        self.assertFalse(self.page._cancel_button.isEnabled())
        self.assertEqual(self.page._status.text(), '')
        self.assertEqual(self.completed.count(), 0)
        self.page._key_input.completed.emit(self.encoded)
        self.assertEqual(self.backend.import_local_key.call_count, 1)
        self.assertEqual(self.backend.cache_newer_pending_local_key_datagram.call_count, 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_starting_another_backend_clears_old_keys_code_and_error_and_updates_cancel_policy(self) -> None:
        """A reused page cannot display an earlier backend's key or confirmation as the new exchange."""
        self.start(allow_cancel=True, local_testing=True)
        self.assertFalse(self.page._cancel_button.isHidden())
        self.page._key_input.set_key_text(self.encoded)
        self.page._set_status('Previous result')
        other = Mock(spec=ReceiverBackend)
        other.settings = Mock(local_testing_mode=False, qubes=False)
        other.cache_newer_pending_local_key_datagram.return_value = False
        other.import_local_key.return_value = 'b6'
        self.page.start_setup(other)
        self.assertTrue(self.page._completion_timer.isActive())
        self.page._completion_timer.stop()
        self.assert_waiting()
        self.assertEqual(self.page._key_input.key_text(), '')
        self.assertEqual(self.page._status.text(), '')
        self.assertTrue(self.page._cancel_button.isHidden())
        self.assertTrue(self.page._cancel_button.isEnabled())
        self.assertFalse(self.page._contrast_slider_row.isHidden())
        self.assertFalse(self.page._key_input._full_text_paste_enabled)
        self.assertIs(QApplication.focusWidget(), self.page._key_input._fields[0])
        other_key = LocalKeyProtectionKey(b'\x44' * 32).to_base10()
        self.page._key_input.set_key_text(other_key)
        other.import_local_key.assert_called_once_with(other_key)
        self.assertEqual(self.backend.import_local_key.call_count, 1)
        self.assertEqual(self.page._confirmation_code.text(), 'b6')

    def test_completion_without_backend_reports_unavailable_and_abort_and_poll_are_safe(self) -> None:
        """Typing before attachment cannot authenticate a local key or leave a running setup timer."""
        self.page._key_input.set_key_text(self.encoded)
        self.assertEqual(self.page._status.text(), 'Receiver backend is not ready.')
        self.assertEqual(self.page._status.styleSheet(), STATUS_STYLE)
        self.assert_waiting()
        self.page._poll_completion()
        self.page.abort()
        self.assertFalse(self.page._completion_timer.isActive())
        self.page._cancel()
        self.assertEqual(self.cancelled.count(), 0)

    def test_import_errors_preserve_editable_input_without_revealing_confirmation(self) -> None:
        """Checksum warnings, ordinary rejection and invalid authenticated data all permit correction."""
        for error, warning in ((ValueError(LOCAL_KEY_CHECKSUM_ERROR), True),
                                (ValueError('Incorrect local key protection key.'), False),
                                (RuntimeError('Invalid local key data.'), False)):
            with self.subTest(error=str(error)):
                self.start(allow_cancel=True)
                self.backend.import_local_key.reset_mock()
                self.backend.import_local_key.side_effect = error
                self.page._key_input.set_key_text(self.encoded)
                self.backend.import_local_key.assert_called_once_with(self.encoded)
                self.assertEqual(self.page._status.text(), str(error))
                self.assertEqual(self.page._status.styleSheet(), WARNING_STATUS_STYLE if warning else STATUS_STYLE)
                self.assertIs(QApplication.focusWidget(), self.page._key_input._fields[-1])
                self.assertTrue(self.page._cancel_button.isEnabled())
                self.assert_waiting()

    def test_new_candidate_before_import_discards_old_input_without_attempting_old_lkpk(self) -> None:
        """Import checks for superseding ciphertext before trying credentials from the previous exchange."""
        self.start(allow_cancel=True)
        self.page._contrast_slider.setValue(75)
        self.backend.cache_newer_pending_local_key_datagram.return_value = True
        self.page._key_input.set_key_text(self.encoded)
        self.backend.import_local_key.assert_not_called()
        self.assertEqual(self.page._key_input.key_text(), '')
        self.assertEqual(self.page._contrast_slider.value(), 0)
        self.assertEqual(self.page._status.text(), 'New local key received from Transmitter')
        self.assertFalse(self.page._cancel_button.isHidden())
        self.assertTrue(self.page._completion_timer.isActive())
        self.assert_waiting()

    def test_polling_new_candidate_resets_accepted_key_and_confirmation_before_next_exchange(self) -> None:
        """A newly received ciphertext resets even an accepted key while awaiting Transmitter confirmation."""
        self.start(allow_cancel=True)
        self.page._key_input.set_key_text(self.encoded)
        self.page._poll_completion()
        self.assertEqual(self.page._confirmation_code.text(), 'a5')
        self.backend.cache_newer_pending_local_key_datagram.return_value = True
        self.page._completion_timer.timeout.emit()
        self.assert_waiting()
        self.assertEqual(self.page._key_input.key_text(), '')
        self.assertEqual(self.page._status.text(), 'New local key received from Transmitter')
        self.assertTrue(self.page._completion_timer.isActive())
        self.backend.discard_pending_local_key_datagrams.assert_not_called()

    def test_transmitter_completion_requires_import_and_checks_new_candidates_before_closing(self) -> None:
        """A completion can close only the imported attempt after checking for superseding ciphertext."""
        self.start()
        self.backend.has_local_key_setup_completion.return_value = True
        self.page._completion_timer.start()
        self.page._completion_timer.timeout.emit()
        self.assertEqual(self.completed.count(), 0)
        self.assertTrue(self.page._completion_timer.isActive())
        self.backend.import_local_key.assert_not_called()
        self.page._key_input.set_key_text(self.encoded)
        self.backend.cache_newer_pending_local_key_datagram.reset_mock()
        self.page._completion_timer.timeout.emit()
        self.assertEqual(self.completed.count(), 1)
        self.assertFalse(self.page._completion_timer.isActive())
        self.backend.cache_newer_pending_local_key_datagram.assert_called_once_with()
        self.backend.has_local_key_setup_completion.assert_called_with(self.backend.local_key_db.lkpk_hash)
        self.page.abort()
        self.backend.discard_pending_local_key_datagrams.assert_not_called()

    def test_cancel_and_repeated_abort_discard_pending_ciphertext_once_per_attempt(self) -> None:
        """Replacement cancellation discards once; a restarted attempt gets independent cleanup."""
        self.start(allow_cancel=True)
        QTest.mouseClick(self.page._cancel_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.cancelled.count(), 1)
        self.assertEqual(self.completed.count(), 0)
        self.backend.discard_pending_local_key_datagrams.assert_called_once_with()
        self.assertFalse(self.page._completion_timer.isActive())
        self.page.abort()
        self.backend.discard_pending_local_key_datagrams.assert_called_once_with()
        self.start(allow_cancel=True)
        self.page.abort()
        self.assertEqual(self.backend.discard_pending_local_key_datagrams.call_count, 2)

    def test_abort_after_success_stops_polling_without_discarding_installed_data(self) -> None:
        """Leaving an accepted setup does not apply the cancellation path to installed keys."""
        self.start()
        self.page._key_input.set_key_text(self.encoded)
        self.page._completion_timer.start()
        self.page.abort()
        self.backend.discard_pending_local_key_datagrams.assert_not_called()
        self.assertFalse(self.page._completion_timer.isActive())
        self.assertEqual(self.page._confirmation_code.text(), 'a5')


if __name__ == '__main__':
    unittest.main()
