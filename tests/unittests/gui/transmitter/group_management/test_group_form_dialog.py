"""Test group-form feedback, account selection, and completion."""

import os
import unittest

from dataclasses import replace
from typing import cast
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import SoftError, ValidationError
from src.gui.common.theme.colors import TEXT_CAUTION
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.create_group_dialog import CreateGroupDialog
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog
from tests.factories import create_contact


class TestGroupFormDialog(unittest.TestCase):
    """Exercise shared form behavior through its real creation specialization."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for input, focus and timer delivery."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create account-distinct contacts with identical displayed nicknames."""
        self.owner = QWidget()
        self.alice = replace(contact_display_from_contact(create_contact()), nick='Same', can_be_group_member=True)
        self.bob = replace(contact_display_from_contact(create_contact('Bob')), nick='Same', can_be_group_member=True)
        self.pending = replace(contact_display_from_contact(create_contact('Pending')), can_be_group_member=False)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.list_contacts.return_value = [self.bob, self.pending, self.alice]
        self.backend.validate_new_group_name.side_effect = self.validate_name
        self.dialog = CreateGroupDialog(self.owner, self.backend, accent_color='#123456')

    def tearDown(self) -> None:
        """Release forms and their owned timers before another test runs."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    @staticmethod
    def validate_name(name: str) -> None:
        """Model the backend's ordinary empty-name validation boundary."""
        if not name.strip():
            raise ValidationError('Error: Group name cannot be empty.')

    def toggle(self, address: str) -> None:
        """Click the actual card for one full account and deliver its pending toggle."""
        card = next(card for card in self.dialog._member_cards if card._address == address)
        toggled = QSignalSpy(card.toggled)
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        card._toggle_timer.start(0)
        self.assertTrue(toggled.wait(1000))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_form_has_no_implicit_selection_or_submission(self) -> None:
        """Opening the form displays validation without creating a group or choosing a member."""
        self.assertFalse(self.dialog.isModal())
        self.assertEqual(self.dialog.minimumWidth(), 560)
        self.assertEqual(self.dialog._name.placeholderText(), 'Group name')
        self.assertEqual(self.dialog._status.text(), 'Error: Group name cannot be empty.')
        self.assertEqual(self.dialog._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertIn(TEXT_CAUTION, self.dialog._status.styleSheet())
        self.assertEqual(self.dialog._member_scroll.horizontalScrollBarPolicy(),
                         Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.assertEqual(self.dialog._member_scroll.verticalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.assertEqual([card._address for card in self.dialog._member_cards],
                         [self.bob.address, self.pending.address, self.alice.address])
        self.assertEqual([card.isEnabled() for card in self.dialog._member_cards], [True, False, True])
        self.assertEqual(self.dialog._selected_addresses, set())
        self.assertFalse(self.dialog.can_submit)
        self.assertIsNone(self.dialog.created_group)
        self.assertFalse(self.dialog.join_existing)
        self.assertEqual(self.dialog.action_text, 'Create')
        self.assertEqual(self.dialog.header_description, '')
        self.backend.list_contacts.assert_called_once_with()
        self.backend.create_group.assert_not_called()
        self.backend.join_group.assert_not_called()

    def test_accent_update_restyles_all_members_without_changing_selection(self) -> None:
        """Updating appearance cannot move account selection or enable an ineligible contact."""
        self.dialog._name.setText('Team')
        self.toggle(self.alice.address)
        self.dialog.set_accent_color('#abcdef')
        self.assertIn('#abcdef', self.dialog._member_scroll.styleSheet())
        for card in self.dialog._member_cards:
            self.assertIn('#abcdef', card.styleSheet())
            self.assertNotIn('#123456', card.styleSheet())
            self.assertEqual(card.property('selected'), 'true' if card._address == self.alice.address else 'false')
        self.assertFalse(self.dialog._member_cards[1].isEnabled())
        self.assertEqual(self.dialog._selected_addresses, {self.alice.address})

    def test_empty_contact_snapshot_remains_a_valid_disabled_form(self) -> None:
        """A profile without contacts can display its draft without inventing selectable recipients."""
        self.backend.list_contacts.return_value = []
        empty = CreateGroupDialog(self.owner, self.backend)
        empty._name.setText('Team')
        self.assertEqual(empty._member_cards, [])
        self.assertFalse(empty.can_submit)
        self.assertIn('Select at least one contact', empty._status.text())
        empty.submit()
        self.backend.create_group.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_draft_title_and_action_notifications_follow_changes_once(self) -> None:
        """Name edits update the draft title while only validity transitions notify the header action."""
        placeholder = QSignalSpy(self.dialog.placeholder_changed)
        enabled = QSignalSpy(self.dialog.action_enabled_changed)
        self.assertEqual(self.dialog.placeholder_title, 'Create Group')
        self.dialog._name.setText('  Team  ')
        self.assertEqual(placeholder.at(0), ['Team'])
        self.assertEqual(enabled.count(), 0)
        self.assertEqual(self.dialog._status.text(), 'Error: Select at least one contact for the group.')
        self.toggle(self.alice.address)
        self.assertEqual(enabled.at(0), [True])
        self.assertEqual(self.dialog._status.text(), '')
        self.dialog._name.setText('New team')
        self.assertEqual(enabled.count(), 1)
        self.dialog._name.setText('   ')
        self.assertEqual(enabled.at(1), [False])
        self.assertEqual(placeholder.count(), 3)
        self.assertEqual(placeholder.at(2), ['Create Group'])
        self.assertEqual(enabled.count(), 2)
        self.assertFalse(self.dialog.can_submit)

    def test_member_selection_is_bound_to_full_addresses_and_owned_by_each_form(self) -> None:
        """Identical nicknames and another open form cannot redirect or inherit a selection."""
        other = CreateGroupDialog(self.owner, self.backend)
        self.dialog._name.setText('Team')
        self.toggle(self.alice.address)
        self.toggle(self.bob.address)
        self.assertEqual(self.dialog._selected_addresses, {self.alice.address, self.bob.address})
        self.toggle(self.alice.address)
        self.assertEqual(self.dialog._selected_addresses, {self.bob.address})
        self.assertEqual(other._selected_addresses, set())
        self.assertTrue(all(card.property('selected') == 'false' for card in other._member_cards))
        self.assertTrue(self.dialog.can_submit)
        self.toggle(self.bob.address)
        self.assertFalse(self.dialog.can_submit)
        self.assertIn('Select at least one contact', self.dialog._status.text())

    def test_focus_and_invalid_submission_return_to_name_without_backend_mutation(self) -> None:
        """A disabled header action cannot bypass validation or issue a backend operation."""
        self.dialog.show()
        self.app.processEvents()
        self.dialog.focus_name()
        self.assertTrue(self.dialog._name.hasFocus())
        self.dialog._name.clearFocus()
        self.assertFalse(self.dialog._name.hasFocus())
        self.dialog.submit()
        self.assertTrue(self.dialog._name.hasFocus())
        self.assertFalse(self.dialog.can_submit)
        self.backend.create_group.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_validation_failures_show_literal_feedback_and_recover_without_losing_members(self) -> None:
        """Backend validation errors disable submission; correction restores the same selected account."""
        self.dialog._name.setText('Team')
        self.toggle(self.bob.address)
        enabled = QSignalSpy(self.dialog.action_enabled_changed)
        errors = (KeyError('Contact disappeared'), RuntimeError('Profile unavailable'),
                  SoftError('Traffic Masking enabled', output=False),
                  ValidationError('<b>Group already exists</b>'), ValueError('Invalid group name'))
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.backend.validate_new_group_name.side_effect = error
                self.dialog._name.setText(type(error).__name__)
                self.assertFalse(self.dialog.can_submit)
                self.assertEqual(self.dialog._status.text(), str(error))
                self.assertEqual(self.dialog._status.textFormat(), Qt.TextFormat.PlainText)
                self.dialog.submit()
                self.backend.create_group.assert_not_called()
                self.assertEqual(self.dialog._selected_addresses, {self.bob.address})
        self.assertEqual(enabled.count(), 1)
        self.assertEqual(enabled.at(0), [False])
        self.backend.validate_new_group_name.side_effect = self.validate_name
        self.dialog._name.setText('Corrected team')
        self.assertTrue(self.dialog.can_submit)
        self.assertEqual(self.dialog._status.text(), '')
        self.assertEqual(enabled.count(), 2)
        self.assertEqual(enabled.at(1), [True])

    def test_backend_rejection_preserves_the_form_and_retry_accepts_the_returned_group(self) -> None:
        """An unsuccessful operation cannot close the draft; a later success retains the backend's exact result."""
        self.dialog._name.setText('  Draft name  ')
        self.toggle(self.bob.address)
        group = GroupDisplay('Saved name', 'REMOTE12', (self.bob.address,), False, True)
        self.backend.create_group.side_effect = [SoftError('<b>Traffic Masking enabled</b>', output=False), group]
        accepted = QSignalSpy(self.dialog.accepted)
        self.dialog.submit()
        self.assertEqual(accepted.count(), 0)
        self.assertIsNone(self.dialog.created_group)
        self.assertEqual(self.dialog._status.text(), '<b>Traffic Masking enabled</b>')
        self.assertTrue(self.dialog.can_submit)
        self.assertEqual(self.dialog._selected_addresses, {self.bob.address})
        self.dialog.submit()
        self.assertEqual(accepted.count(), 1)
        self.assertIs(self.dialog.created_group, group)
        self.assertEqual(self.dialog.result(), self.dialog.DialogCode.Accepted.value)
        self.assertEqual(self.backend.create_group.call_count, 2)
        self.backend.create_group.assert_called_with('  Draft name  ', [self.bob.address])
        self.backend.join_group.assert_not_called()

    def test_base_hooks_require_explicit_group_workflow_specialization(self) -> None:
        """The shared form's unspecialized hooks fail rather than silently accepting unspecified operations."""
        with self.assertRaises(NotImplementedError):
            GroupFormDialog._build_identity_fields(self.dialog, cast(QVBoxLayout, self.dialog.layout()))
        with self.assertRaises(NotImplementedError):
            GroupFormDialog._validate_identity(self.dialog)
        with self.assertRaises(NotImplementedError):
            GroupFormDialog._submit_group(self.dialog)
