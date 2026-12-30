"""Test account entry, validation, scrolling and profile-bound comparison feedback."""

import os
import unittest

from typing import cast
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.common.exceptions import SoftError
from src.common.statics import KexMethod
from src.common.utils.validators import MAX_ONION_ADDRESS_INPUT_LENGTH
from src.gui.common.theme.colors import TEXT_DANGER
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddressChunkBox, AddContactDialog
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_TITLE, CAUTION_TEXT_COLOR, SUCCESS_TEXT_COLOR
from tests.factories import create_contact, nick_to_contact_pub_key


VALID_ACCOUNT = nick_to_contact_pub_key('Bob').onion_address
OWN_ACCOUNT = nick_to_contact_pub_key('Source').onion_address


class TestAddContactDialog(unittest.TestCase):
    """Require a valid remote identity before acceptance and keep feedback bound to the requested profile."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for account fields, clipboard and scrolling."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a process-free standalone form and preserve the user's clipboard."""
        self.owner = QWidget()
        self.dialog = AddContactDialog(self.owner)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service = Mock(onion_addr_user=OWN_ACCOUNT)
        self.backend.list_contacts.return_value = []
        self.clipboard = QApplication.clipboard().text()

    def tearDown(self) -> None:
        """Cancel owned reveals and restore the clipboard before another test runs."""
        QApplication.clipboard().setText(self.clipboard)
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def show_form(self, height: int) -> None:
        """Lay out the real form at a constrained height for viewport tests."""
        self.dialog.resize(520, height)
        self.dialog.show()
        self.app.processEvents()

    def assert_in_view(self, widget: QWidget) -> None:
        """Require the entire focused input or feedback row to remain inside its viewport."""
        viewport = self.dialog._add_contact_scroll.viewport()
        self.assertGreaterEqual(widget.mapTo(viewport, widget.rect().topLeft()).y(), 0)
        self.assertLess(widget.mapTo(viewport, widget.rect().bottomLeft()).y(), viewport.height())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_warning_and_blank_draft_do_not_authorize_submission(self) -> None:
        """Account provenance stays visible while an empty draft remains unaccepted."""
        warning = next(label for label in self.dialog.findChildren(QLabel) if 'ONLY type' in label.text())
        self.assertEqual(warning.text(), 'WARNING: ONLY type the address from Networked Computer.')
        self.assertIn(TEXT_DANGER, warning.styleSheet())
        self.assertEqual(self.dialog.windowTitle(), 'Add Contact Address')
        self.assertFalse(self.dialog.isModal())
        self.assertEqual(self.dialog.address, '')
        self.assertEqual(self.dialog.nick, '')
        self.assertEqual(self.dialog.entered_nick, '')
        self.assertEqual(self.dialog.placeholder_title, ADD_CONTACT_PLACEHOLDER_TITLE)
        self.assertEqual(self.dialog.kex_type, KexMethod.MLKEM1024_X448)
        self.assertFalse(self.dialog.can_submit)
        self.assertTrue(self.dialog._address_status.isHidden())
        self.assertEqual(self.dialog._address_status.textFormat(), Qt.TextFormat.PlainText)
        self.assertTrue(all(isinstance(field, AddressChunkBox) for field in self.dialog._address._fields))

    def test_draft_restoration_and_accent_change_preserve_identity_and_exchange(self) -> None:
        """Returning from another workflow step restores the remote account, entered nickname and PSK choice."""
        restored = AddContactDialog(self.owner, initial_address=VALID_ACCOUNT.upper(), initial_nick='  Bob  ',
                                    initial_kex_type=KexMethod.PSK, accent_color='#123456')
        self.assertEqual(restored.address, VALID_ACCOUNT)
        self.assertEqual(restored.nick, 'Bob')
        self.assertEqual(restored.entered_nick, 'Bob')
        self.assertEqual(restored.placeholder_title, 'Bob')
        self.assertEqual(restored.kex_type, KexMethod.PSK)
        restored.set_accent_color('#abcdef')
        self.assertIn('#abcdef', restored._add_contact_scroll.styleSheet())
        self.assertEqual(restored.address, VALID_ACCOUNT)
        self.assertEqual(restored.kex_type, KexMethod.PSK)
        unknown = AddContactDialog(self.owner, initial_kex_type='unsupported')
        self.assertEqual(unknown.kex_type, KexMethod.MLKEM1024_X448)

    def test_complete_valid_invalid_and_partial_addresses_color_all_chunks_consistently(self) -> None:
        """Incomplete entry has no verdict, checksum failure is cautionary, and authenticated account syntax is successful."""
        for address, expected, absent in (('a' * 56, CAUTION_TEXT_COLOR, SUCCESS_TEXT_COLOR),
                                          (VALID_ACCOUNT, SUCCESS_TEXT_COLOR, CAUTION_TEXT_COLOR),
                                          (VALID_ACCOUNT[:-1], None, None)):
            with self.subTest(address=address):
                self.dialog._address.set_address_text(address)
                for field in self.dialog._address._fields:
                    if expected is not None:
                        self.assertIn(expected, field.styleSheet())
                        self.assertNotIn(absent, field.styleSheet())
                    else:
                        self.assertNotIn(CAUTION_TEXT_COLOR, field.styleSheet())
                        self.assertNotIn(SUCCESS_TEXT_COLOR, field.styleSheet())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_address_filter_placeholder_and_clear_keep_exact_chunk_contents(self) -> None:
        """Chunk formatting cannot alter the account attached to nickname and draft-row updates."""
        changed = QSignalSpy(self.dialog.placeholder_changed)
        formatted = ' '.join(VALID_ACCOUNT[index:index + 7].upper() for index in range(0, 56, 7))
        self.dialog._address.set_address_text(formatted)
        self.assertEqual(self.dialog.address, VALID_ACCOUNT)
        self.assertEqual(self.dialog.nick, VALID_ACCOUNT[:5])
        self.assertEqual(self.dialog.placeholder_title, VALID_ACCOUNT[:5])
        self.assertEqual(changed.at(changed.count() - 1), [VALID_ACCOUNT[:5], VALID_ACCOUNT])
        self.dialog._nick.setText('  Exact recipient  ')
        self.assertEqual(changed.at(changed.count() - 1), ['Exact recipient', VALID_ACCOUNT])
        self.dialog._address.clear()
        self.assertEqual(self.dialog.address, '')
        self.assertFalse(self.dialog.can_submit)
        self.dialog._address.set_address_text('A!2 7?')
        self.assertEqual(self.dialog.address, 'a27')

    def test_scroll_follows_forward_entry_and_repeated_backspace(self) -> None:
        """Typing and deleting across chunk rows keeps the active field visible at a small panel height."""
        self.show_form(180)
        self.dialog.focus_address()
        self.app.processEvents()
        fields = self.dialog._address._fields
        scrollbar = self.dialog._add_contact_scroll.verticalScrollBar()
        for index in range(7):
            QTest.keyClicks(fields[index], 'aaaaaaa')
            self.app.processEvents()
            self.assertTrue(fields[index + 1].hasFocus())
            self.assert_in_view(fields[index + 1])
        forward_scroll = scrollbar.value()
        self.assertGreater(forward_scroll, 0)
        for _ in range(49):
            focus = self.app.focusWidget()
            self.assertIsNotNone(focus)
            QTest.keyClick(cast(QWidget, focus), Qt.Key.Key_Backspace)
            self.app.processEvents()
        self.assertTrue(fields[0].hasFocus())
        self.assert_in_view(fields[0])
        self.assertLess(scrollbar.value(), forward_scroll)

    def test_completed_addresses_reveal_error_or_remaining_fields_and_stale_reveal_does_nothing(self) -> None:
        """Checksum errors scroll to feedback; valid completion scrolls to nickname and exchange controls."""
        self.show_form(260)
        scrollbar = self.dialog._add_contact_scroll.verticalScrollBar()
        self.dialog._address.set_address_text('a' * 56)
        self.app.processEvents()
        self.app.processEvents()
        self.assertFalse(self.dialog.can_submit)
        self.assertIn('Checksum error', self.dialog._address_status.text())
        self.assert_in_view(self.dialog._address_status)
        self.assertLess(scrollbar.value(), scrollbar.maximum())
        self.dialog._address.set_address_text(VALID_ACCOUNT)
        self.app.processEvents()
        self.app.processEvents()
        self.assertTrue(self.dialog.can_submit)
        self.assertTrue(self.dialog._address_status.isHidden())
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.assert_in_view(self.dialog._nick)
        self.assert_in_view(self.dialog._kex_type)
        self.dialog._address.set_address_text(VALID_ACCOUNT)
        self.dialog._address.clear()
        scrollbar.setValue(0)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 0)
        self.assertFalse(self.dialog.can_submit)

    def test_real_whole_address_paste_validates_and_rejects_short_or_bad_checksum_values(self) -> None:
        """Validate full-account pastes before replacing a partial draft from any field."""
        self.show_form(260)
        field = self.dialog._address._fields[-1]
        accepted = QSignalSpy(self.dialog.accepted)
        formatted = ' '.join(VALID_ACCOUNT[index:index + 7].upper() for index in range(0, 56, 7))
        for text, expected_address, valid in ((formatted, VALID_ACCOUNT, True),
                                               ('a' * 56, '', False), (VALID_ACCOUNT + 'a', '', False),
                                               ('short', '', False)):
            with self.subTest(text=text):
                self.dialog._address.clear()
                QApplication.clipboard().setText(text)
                field.setFocus()
                QTest.keyClick(field, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                self.assertEqual(self.dialog.address, expected_address)
                self.assertEqual(self.dialog.can_submit, valid)
        self.assertIn('invalid characters', self.dialog._address_status.text())
        self.assertEqual(accepted.count(), 0)

        self.dialog._backend = self.backend
        self.dialog._address.set_address_text('abc')
        QApplication.clipboard().setText(OWN_ACCOUNT)
        field.paste()
        self.assertEqual(self.dialog.address, 'abc')
        self.assertFalse(self.dialog.can_submit)

    def test_account_paste_accepts_formatting_only_within_the_raw_limit(self) -> None:
        """Accept spaces and line endings within the allowance and preserve the draft above it."""
        address_input = self.dialog._address
        field         = address_input._fields[-1]
        rejected      = QSignalSpy(address_input.input_rejected)
        paste_request = QSignalSpy(field.full_text_paste_requested)
        clipboard     = QApplication.clipboard()
        formatted     = '\r\n' + ' '.join(VALID_ACCOUNT[index:index + 7] for index in range(0, 56, 7)) + '\r\n'
        formatted     = formatted.ljust(MAX_ONION_ADDRESS_INPUT_LENGTH)

        clipboard.setText(formatted)
        field.paste()
        self.assertEqual(self.dialog.address, VALID_ACCOUNT)
        self.assertEqual(paste_request.count(), 1)

        address_input.set_address_text('abc')
        oversized = formatted + ' '
        clipboard.setText(oversized)
        field.paste()
        address_input.set_address_text(oversized)

        self.assertEqual(rejected.count(), 2)
        self.assertEqual(paste_request.count(), 1)
        self.assertEqual(self.dialog.address, 'abc')
        self.assertEqual(clipboard.text(), oversized)

    def test_address_setter_rejects_non_ascii_before_lowercasing(self) -> None:
        """Reject a Unicode letter whose lowercase mapping is in the account alphabet."""
        address_input = self.dialog._address
        address_input.set_address_text('abc')
        rejected = QSignalSpy(address_input.input_rejected)
        address_input.set_address_text('K')

        self.assertEqual(rejected.count(), 1)
        self.assertEqual(self.dialog.address, 'abc')

    def test_deletion_cancels_pending_address_reveal(self) -> None:
        """Closing the form immediately after completion cannot run a reveal on its deleted widgets."""
        destroyed = QSignalSpy(self.dialog._reveal_timer.destroyed)
        self.dialog._address.set_address_text(VALID_ACCOUNT)
        self.assertTrue(self.dialog._reveal_timer.isActive())
        self.assertIs(self.dialog._reveal_timer.parent(), self.dialog)
        self.dialog.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(destroyed.count(), 1)

    def test_oversized_address_preserves_draft_and_reports_rejection(self) -> None:
        """Reject an oversized replacement without truncating the existing account."""
        self.dialog._address.set_address_text(VALID_ACCOUNT)
        enabled = QSignalSpy(self.dialog.ok_enabled_changed)
        self.dialog._address.set_address_text(VALID_ACCOUNT + 'a')
        self.assertEqual(self.dialog.address, VALID_ACCOUNT)
        self.assertEqual(enabled.at(enabled.count() - 1), [False])
        self.assertEqual(self.dialog._address_status.text(),
                         'Error: Input is too long or contains invalid characters.')
        self.assertFalse(self.dialog._address_status.isHidden())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_partial_feedback_uses_explicit_profile_legacy_active_profile_or_no_uncommitted_profile(self) -> None:
        """A chosen profile's comparison traffic cannot fall back to an unrelated sidebar profile."""
        for profile_id, expected_args in ((None, ('abc',)), ('a' * 64, ('abc', 'a' * 64)), ('', None)):
            with self.subTest(profile_id=profile_id):
                self.backend.queue_partial_tfc_address.reset_mock()
                form = AddContactDialog(self.owner, self.backend, profile_id_hex=profile_id)
                form._address.set_address_text('abc')
                if expected_args is None:
                    self.backend.queue_partial_tfc_address.assert_not_called()
                else:
                    self.backend.queue_partial_tfc_address.assert_called_once_with(*expected_args)
                self.assertFalse(form.can_submit)

    def test_comparison_feedback_failure_never_authorizes_or_blocks_valid_submission(self) -> None:
        """Relay feedback failures are best effort; acceptance still uses local and backend account validation."""
        form = AddContactDialog(self.owner, self.backend, profile_id_hex='b' * 64)
        for error in (RuntimeError('Relay unavailable'), ValueError('Profile changed'), OSError('Queue unavailable'),
                       SoftError('Feedback disabled', output=False)):
            with self.subTest(error=type(error).__name__):
                self.backend.queue_partial_tfc_address.side_effect = error
                form._address.set_address_text('bad')
                self.assertFalse(form.can_submit)
                form._address.set_address_text(VALID_ACCOUNT)
                self.assertTrue(form.can_submit)
        accepted = QSignalSpy(form.accepted)
        form.submit()
        self.assertEqual(accepted.count(), 1)

    def test_submit_rechecks_own_and_duplicate_addresses_before_acceptance(self) -> None:
        """A previously valid account cannot be accepted after it becomes a contact in the selected profile."""
        form = AddContactDialog(self.owner, self.backend)
        accepted = QSignalSpy(form.accepted)
        form._address.set_address_text(OWN_ACCOUNT)
        self.assertFalse(form.can_submit)
        form.submit()
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(form._address_status.text())
        form._address.set_address_text(VALID_ACCOUNT)
        self.assertTrue(form.can_submit)
        self.backend.list_contacts.return_value = [contact_display_from_contact(create_contact('Bob'))]
        form.submit()
        self.assertEqual(accepted.count(), 0)
        self.assertEqual(form._address_status.text(), 'Error: This address is already a contact on the selected profile.')
        self.backend.list_contacts.return_value = []
        form.submit()
        self.assertEqual(accepted.count(), 1)
