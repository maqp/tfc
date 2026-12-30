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
from typing import cast, ClassVar
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QFont
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLineEdit, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.exceptions import ValidationError
from src.gui.common.theme.fonts import atkinson_mono_font
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.group_management.join_group_dialog import JoinGroupDialog
from tests.factories import create_contact


class TestJoinGroupDialog(unittest.TestCase):
    """Keep public group ID, local group name and selected accounts in their intended backend fields."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for real input fields and member timers."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a join form with distinct contacts and a process-free backend boundary."""
        self.owner = QWidget()
        self.bob = replace(contact_display_from_contact(create_contact('Bob')), can_be_group_member=True)
        self.carol = replace(contact_display_from_contact(create_contact('Carol')), can_be_group_member=True)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.list_contacts.return_value = [self.carol, self.bob]
        self.dialog = JoinGroupDialog(self.owner, self.backend)

    def tearDown(self) -> None:
        """Delete the form and cancel its owned card timers."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_join_fields_preserve_normal_font_size_and_explicit_join_identity(self) -> None:
        """The ID field uses a fixed-width font without enlarging ordinary settings text."""
        reference = QLineEdit(self.owner)
        self.assertEqual(self.dialog._group_id.font().pointSizeF(), reference.font().pointSizeF())
        self.assertEqual(self.dialog._group_id.font().family(), 'Atkinson Hyperlegible Mono')
        self.assertIn('Atkinson Hyperlegible Mono', self.dialog._group_id.styleSheet())
        self.assertNotIn('font-size', self.dialog._group_id.styleSheet())
        self.assertEqual(self.dialog._group_id.width(),
                         132 + self.dialog._group_id.fontMetrics().horizontalAdvance('00'))
        self.assertTrue(self.dialog.join_existing)
        self.assertEqual(self.dialog.action_text, 'Join')
        self.assertEqual(self.dialog.header_description, '')
        self.assertEqual(self.dialog._group_id.placeholderText(), 'Group ID')
        self.backend.join_group.assert_not_called()

    def test_pixel_sized_application_font_uses_the_existing_monospace_fallback(self) -> None:
        """A pixel-sized system font has no point size to copy into the group-ID font."""
        original = QApplication.font()
        pixel_font = QFont(original)
        pixel_font.setPixelSize(18)
        try:
            QApplication.setFont(pixel_font)
            expected = atkinson_mono_font().pointSizeF()
            with patch.object(QWidget, 'font', return_value=pixel_font):
                dialog = JoinGroupDialog(self.owner, self.backend)
            self.assertEqual(dialog._group_id.font().pointSizeF(), expected)
            self.assertEqual(dialog._group_id.font().family(), 'Atkinson Hyperlegible Mono')
        finally:
            QApplication.setFont(original)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_name_and_id_errors_disable_join_until_both_validate(self) -> None:
        """Correcting only one identity field cannot bypass the other field's backend validation."""
        self.dialog._set_member_selected(self.bob.address, True)
        self.backend.validate_new_group_name.side_effect = ValidationError('Invalid name')
        self.dialog._name.setText('Bad name')
        self.assertFalse(self.dialog.can_submit)
        self.assertEqual(self.dialog._status.text(), 'Invalid name')
        self.dialog.submit()
        self.backend.join_group.assert_not_called()
        self.backend.validate_new_group_name.side_effect = None
        self.backend.validate_new_group_id.side_effect = ValidationError('Invalid group ID')
        self.dialog._name.setText('Team')
        self.dialog._group_id.setText('Wrong ID')
        self.assertFalse(self.dialog.can_submit)
        self.assertEqual(self.dialog._status.text(), 'Invalid group ID')
        self.backend.validate_new_group_id.assert_called_with('Wrong ID')
        self.dialog.submit()
        self.backend.join_group.assert_not_called()
        self.backend.validate_new_group_id.side_effect = None
        self.dialog._group_id.setText('VALID123')
        self.assertTrue(self.dialog.can_submit)
        self.assertEqual(self.dialog._status.text(), '')

    def test_join_requires_a_selected_contact_even_with_a_valid_name_and_id(self) -> None:
        """Keep Join disabled until at least one contact is selected."""
        self.dialog._name.setText('Team')
        self.dialog._group_id.setText('VALID123')
        accepted = QSignalSpy(self.dialog.accepted)
        self.assertFalse(self.dialog.can_submit)
        self.assertEqual(self.dialog._status.text(), 'Error: Select at least one contact for the group.')
        self.dialog.submit()
        self.backend.join_group.assert_not_called()
        self.assertIsNone(self.dialog.created_group)
        self.assertEqual(accepted.count(), 0)

        self.dialog._set_member_selected(self.bob.address, True)
        self.assertTrue(self.dialog.can_submit)
        self.dialog._set_member_selected(self.bob.address, False)
        self.assertFalse(self.dialog.can_submit)
        self.dialog.submit()
        self.backend.join_group.assert_not_called()
        self.assertEqual(accepted.count(), 0)

    def test_join_passes_the_exact_name_id_and_sorted_selected_contact_addresses(self) -> None:
        """Membership selection cannot cross-wire a contact account with the public group ID."""
        self.dialog._name.setText('Local name')
        self.dialog._group_id.setText('REMOTE12')
        for card in self.dialog._member_cards:
            changed = QSignalSpy(card.toggled)
            QTest.mouseClick(card, Qt.MouseButton.LeftButton)
            card._toggle_timer.start(0)
            self.assertTrue(changed.wait(1000))
        addresses = sorted([self.bob.address, self.carol.address])
        group = GroupDisplay('Local name', 'REMOTE12', tuple(addresses), False, True)
        self.backend.join_group.return_value = group
        accepted = QSignalSpy(self.dialog.accepted)
        self.dialog.submit()
        self.backend.join_group.assert_called_once_with('Local name', 'REMOTE12', addresses)
        self.backend.create_group.assert_not_called()
        self.assertIs(self.dialog.created_group, group)
        self.assertEqual(accepted.count(), 1)

    def test_backend_rejection_does_not_accept_or_replace_the_group_result(self) -> None:
        """A backend failure remains visible and cannot be reported as a successful join."""
        self.dialog._name.setText('Team')
        self.dialog._group_id.setText('VALID123')
        self.dialog._set_member_selected(self.bob.address, True)
        self.backend.join_group.side_effect = RuntimeError('Traffic Masking enabled')
        accepted = QSignalSpy(self.dialog.accepted)
        self.dialog.submit()
        self.assertEqual(accepted.count(), 0)
        self.assertIsNone(self.dialog.created_group)
        self.backend.join_group.assert_called_once_with('Team', 'VALID123', [self.bob.address])
        self.assertEqual(self.dialog._status.text(), 'Traffic Masking enabled')
