"""Test the create workflow's dialog binding and completion status."""

import os
import unittest

from dataclasses import replace
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.create_group_dialog import CreateGroupDialog
from src.gui.transmitter.group_management.create_group_flow import CreateGroupFlow
from tests.factories import create_contact


class TestCreateGroupFlow(unittest.TestCase):
    """Keep the create workflow associated with its requested owner and backend."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for real flow-created forms."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare two distinct owning profiles with separate contact snapshots."""
        self.owner = QWidget()
        self.other_owner = QWidget(self.owner)
        self.alice = replace(contact_display_from_contact(create_contact()), can_be_group_member=True)
        self.bob = replace(contact_display_from_contact(create_contact('Bob')), can_be_group_member=True)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.list_contacts.return_value = [self.alice]
        self.other_backend = Mock(spec=TransmitterBackend)
        self.other_backend.list_contacts.return_value = [self.bob]
        self.flow = CreateGroupFlow()

    def tearDown(self) -> None:
        """Delete both forms and their contact-card timers."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_factory_binds_each_create_form_to_its_exact_owner_backend_and_accent(self) -> None:
        """Separate factory calls cannot reuse another profile's form, contacts or appearance."""
        first = self.flow.create_dialog(self.owner, self.backend, '#123456')
        second = self.flow.create_dialog(self.other_owner, self.other_backend, '#abcdef')
        self.assertIsInstance(first, CreateGroupDialog)
        self.assertIsInstance(second, CreateGroupDialog)
        self.assertIsNot(first, second)
        self.assertIs(first.parentWidget(), self.owner)
        self.assertIs(second.parentWidget(), self.other_owner)
        self.assertIs(first._backend, self.backend)
        self.assertIs(second._backend, self.other_backend)
        self.assertEqual([card._address for card in first._member_cards], [self.alice.address])
        self.assertEqual([card._address for card in second._member_cards], [self.bob.address])
        self.assertIn('#123456', first._member_scroll.styleSheet())
        self.assertIn('#abcdef', second._member_scroll.styleSheet())
        self.assertIn('#123456', first._member_cards[0].styleSheet())
        self.assertIn('#abcdef', second._member_cards[0].styleSheet())
        self.assertFalse(self.flow.join_existing)
        self.assertFalse(first.join_existing)
        self.assertFalse(second.join_existing)
        self.backend.list_contacts.assert_called_once_with()
        self.other_backend.list_contacts.assert_called_once_with()
        self.backend.create_group.assert_not_called()
        self.backend.join_group.assert_not_called()
        self.other_backend.create_group.assert_not_called()
        self.other_backend.join_group.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_success_status_names_the_backend_returned_group(self) -> None:
        """Use the group returned by completion even when a draft or previous group exists."""
        first = GroupDisplay("Alice's <b>team</b>", 'GROUP123', (self.alice.address,), False, True)
        second = GroupDisplay('Bób team', 'OTHER123', (self.bob.address,), True, False)
        self.assertEqual(self.flow.success_status(first), "Created group 'Alice's <b>team</b>'")
        self.assertEqual(self.flow.success_status(second), "Created group 'Bób team'")

    def test_cancel_status_is_creation_specific_with_or_without_a_retained_form(self) -> None:
        """Cancellation reports creation and never invokes either group operation."""
        dialog = self.flow.create_dialog(self.owner, self.backend, '#123456')
        dialog.reject()
        self.assertEqual(self.flow.cancel_status(dialog), 'Create group cancelled')
        self.assertEqual(self.flow.cancel_status(None), 'Create group cancelled')
        self.backend.create_group.assert_not_called()
        self.backend.join_group.assert_not_called()
