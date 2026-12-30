"""Test create-group identity validation and exact account-bound submission."""

import os
import unittest

from dataclasses import replace
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import ValidationError
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.create_group_dialog import CreateGroupDialog
from tests.factories import create_contact


class TestCreateGroupDialog(unittest.TestCase):
    """Require valid identity and explicit eligible membership before creation."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for real member-card selection."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create distinct eligible recipients and a blocked key-exchange contact."""
        self.owner = QWidget()
        self.bob = replace(contact_display_from_contact(create_contact('Bob')), can_be_group_member=True)
        self.carol = replace(contact_display_from_contact(create_contact('Carol')), can_be_group_member=True)
        self.pending = replace(contact_display_from_contact(create_contact('Pending')), can_be_group_member=False)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.list_contacts.return_value = [self.carol, self.pending, self.bob]
        self.dialog = CreateGroupDialog(self.owner, self.backend)

    def tearDown(self) -> None:
        """Cancel owned card timers and release the form."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def toggle(self, address: str) -> None:
        """Select the actual card carrying the requested full account."""
        card = next(card for card in self.dialog._member_cards if card._address == address)
        changed = QSignalSpy(card.toggled)
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        card._toggle_timer.start(0)
        self.assertTrue(changed.wait(1000))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_create_header_and_initial_disabled_action(self) -> None:
        """Creation opens with no implicit member selection or backend operation."""
        self.assertEqual(self.dialog.windowTitle(), 'Create Group')
        self.assertEqual(self.dialog.action_text, 'Create')
        self.assertEqual(self.dialog.header_description, '')
        self.assertEqual(self.dialog._name.placeholderText(), 'Group name')
        self.assertNotIn('Group name', [label.text() for label in self.dialog.findChildren(QLabel)])
        self.assertNotIn('Create Group', [label.text() for label in self.dialog.findChildren(QLabel)])
        self.assertFalse(self.dialog.join_existing)
        self.assertFalse(self.dialog.can_submit)
        self.assertIn('Select at least one contact', self.dialog._status.text())
        self.backend.create_group.assert_not_called()
        self.backend.join_group.assert_not_called()
        self.dialog._name.setText('Team')
        self.assertEqual(self.dialog.placeholder_title, 'Team')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_eligible_selection_enables_creation_and_submission_uses_exact_sorted_addresses(self) -> None:
        """Selecting Carol and Bob must create that membership without the blocked contact."""
        self.dialog._name.setText('Team')
        self.toggle(self.carol.address)
        self.toggle(self.bob.address)
        addresses = sorted([self.bob.address, self.carol.address])
        group = GroupDisplay('Team', 'GROUP123', tuple(addresses), False, True)
        self.backend.create_group.return_value = group
        accepted = QSignalSpy(self.dialog.accepted)
        self.assertTrue(self.dialog.can_submit)
        self.dialog.submit()
        self.backend.create_group.assert_called_once_with('Team', addresses)
        self.backend.join_group.assert_not_called()
        self.assertIs(self.dialog.created_group, group)
        self.assertEqual(accepted.count(), 1)
        self.assertNotIn(self.pending.address, addresses)

    def test_invalid_name_and_empty_membership_prevent_backend_creation(self) -> None:
        """Validation feedback must keep creation disabled until both identity and membership are valid."""
        self.dialog._name.setText('Team')
        self.toggle(self.bob.address)
        self.backend.validate_new_group_name.side_effect = ValidationError('Group name already exists')
        self.dialog._name.setText('Existing name')
        self.assertFalse(self.dialog.can_submit)
        self.assertEqual(self.dialog._status.text(), 'Group name already exists')
        self.dialog.submit()
        self.backend.create_group.assert_not_called()
        self.backend.validate_new_group_name.assert_called_with('Existing name')
        self.backend.validate_new_group_name.side_effect = None
        self.dialog._name.setText('Valid name')
        self.assertTrue(self.dialog.can_submit)
        self.toggle(self.bob.address)
        self.assertFalse(self.dialog.can_submit)
        self.dialog.submit()
        self.backend.create_group.assert_not_called()

    def test_backend_failure_keeps_the_form_unaccepted_and_displays_the_error(self) -> None:
        """A rejected creation cannot become a successful group result."""
        self.dialog._name.setText('Team')
        self.toggle(self.bob.address)
        self.backend.create_group.side_effect = RuntimeError('Traffic Masking enabled')
        accepted = QSignalSpy(self.dialog.accepted)
        self.dialog.submit()
        self.backend.create_group.assert_called_once_with('Team', [self.bob.address])
        self.assertEqual(self.dialog._status.text(), 'Traffic Masking enabled')
        self.assertIsNone(self.dialog.created_group)
        self.assertEqual(accepted.count(), 0)

    def test_cancel_never_creates_a_group(self) -> None:
        """Cancelling a ready form cannot submit its selected contact."""
        self.dialog._name.setText('Team')
        self.toggle(self.bob.address)
        self.dialog.reject()
        self.backend.create_group.assert_not_called()
