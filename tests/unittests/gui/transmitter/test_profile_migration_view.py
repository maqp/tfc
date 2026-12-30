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

import unittest

from typing import cast, ClassVar

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QAbstractItemView, QApplication, QSizePolicy

from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import ContactProfileChoice
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.profile_migration_view import ProfileMigrationView
from tests.factories import create_contact, nick_to_profile_pub_key


class TestProfileMigrationView(unittest.TestCase):
    """Protect explicit contact and destination choices in the migration form."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for native selection, signals and contextual help."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create a visible form with real contacts and distinct profile keys."""
        self.source      = nick_to_profile_pub_key('Work')
        self.destination = nick_to_profile_pub_key('Personal')
        self.contacts    = [create_contact(), create_contact('Bob')]

        self.profiles = [ProfileDisplay(self.destination.public_bytes_raw.hex(), 'Personal',
                                        self.destination.onion_address, 'personal', True, True, True, 'UTC', ()),
                         ProfileDisplay(self.source.public_bytes_raw.hex(), 'Work',
                                        self.source.onion_address, 'work', False, False, False, 'UTC', ())]
        self.actions: list[str] = []
        self.view = ProfileMigrationView(cancel           = lambda: self.actions.append('cancel'),
                                         open_help        = lambda: self.actions.append('help'),
                                         contacts         = self.contacts,
                                         existing_profile = self.source,
                                         accent_color     = '#123456')
        self.view.resize(900, 600)
        self.view.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Close the form and release its owned widgets and popovers."""
        self.view.dismiss_info()
        self.view.close()
        self.view.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_initial_form_renders_contacts_without_selecting_or_submitting(self) -> None:
        """Expose names and short addresses while retaining the full account addresses."""
        selected = QSignalSpy(self.view.contacts_selected)
        self.assertIs(self.view.existing_profile, self.source)
        self.assertEqual(self.view._title.text(), 'Select Contacts to Migrate')
        self.assertEqual(self.view._title.objectName(), 'pageTitle')
        self.assertEqual(self.view.selected_contacts, ())
        self.assertIsNone(self.view.profile_choice)
        self.assertIs(self.view._content.currentWidget(), self.view.contact_list)
        self.assertEqual(self.view.contact_list.selectionMode(), QAbstractItemView.SelectionMode.MultiSelection)
        self.assertEqual(self.view.contact_list.count(), len(self.contacts))
        self.assertEqual(self.view.contact_list.selectedItems(), [])
        self.assertFalse(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
        self.assertEqual(self.view.ok_button.property('role'), 'send')

        for row, contact in enumerate(self.contacts):
            with self.subTest(row=row):
                item = self.view.contact_list.item(row)
                self.assertIsNotNone(item)
                assert item is not None
                self.assertEqual(item.data(Qt.ItemDataRole.UserRole), contact.onion_address)
                self.assertEqual(item.data(RecipientListDelegate.TITLE_ROLE), contact.nick.value)
                self.assertEqual(item.data(RecipientListDelegate.META_ROLE), contact.onion_pub_key.short_address)
                self.assertIs(self.view._contact_keys[contact.onion_address], contact.onion_pub_key)
        QTest.mouseClick(self.view.ok_button, Qt.MouseButton.LeftButton)
        self.assertEqual(selected.count(), 0)

    def test_native_clicks_toggle_individual_contacts_and_ok_readiness(self) -> None:
        """Keep multiple contacts selected without requiring a keyboard modifier."""
        contact_list = self.view.contact_list
        first        = contact_list.item(0)
        second       = contact_list.item(1)
        assert first is not None and second is not None

        QTest.mouseClick(contact_list.viewport(), Qt.MouseButton.LeftButton,
                         pos=contact_list.visualItemRect(first).center())
        self.assertTrue(first.isSelected())
        self.assertFalse(second.isSelected())
        self.assertTrue(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'true')
        self.assertEqual(self.view.selected_contacts, ())

        QTest.mouseClick(contact_list.viewport(), Qt.MouseButton.LeftButton,
                         pos=contact_list.visualItemRect(second).center())
        self.assertTrue(first.isSelected())
        self.assertTrue(second.isSelected())
        QTest.mouseClick(contact_list.viewport(), Qt.MouseButton.LeftButton,
                         pos=contact_list.visualItemRect(first).center())
        self.assertFalse(first.isSelected())
        self.assertTrue(second.isSelected())
        QTest.mouseClick(contact_list.viewport(), Qt.MouseButton.LeftButton,
                         pos=contact_list.visualItemRect(second).center())
        self.assertEqual(contact_list.selectedItems(), [])
        self.assertFalse(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')

    def test_contact_submission_stores_original_keys_before_notifying(self) -> None:
        """Use full account bindings even when row order and visible labels change."""
        selected = QSignalSpy(self.view.contacts_selected)
        profile  = QSignalSpy(self.view.profile_selected)

        observed: list[tuple[OnionPublicKeyContact, ...]] = []
        self.view.contacts_selected.connect(lambda: observed.append(self.view.selected_contacts))
        contact_list = self.view.contact_list
        second       = contact_list.takeItem(1)
        assert second is not None
        contact_list.insertItem(0, second)
        second.setData(RecipientListDelegate.TITLE_ROLE, 'Alice')
        second.setData(RecipientListDelegate.META_ROLE, self.contacts[0].onion_pub_key.short_address)
        second.setSelected(True)

        QTest.mouseClick(self.view.ok_button, Qt.MouseButton.LeftButton)
        self.assertEqual(selected.count(), 1)
        self.assertEqual(profile.count(), 0)
        self.assertEqual(self.view.selected_contacts, (self.contacts[1].onion_pub_key,))
        self.assertIs(self.view.selected_contacts[0], self.contacts[1].onion_pub_key)
        self.assertEqual(observed, [(self.contacts[1].onion_pub_key,)])

        contact_list.selectAll()
        self.view.store_selected_contacts()
        self.assertEqual(len(self.view.selected_contacts), 2)
        self.assertEqual(set(self.view.selected_contacts), {contact.onion_pub_key for contact in self.contacts})
        contact_list.clearSelection()
        self.view.store_selected_contacts()
        self.assertEqual(self.view.selected_contacts, ())
        self.assertEqual(selected.count(), 1)

    def test_empty_contact_list_cannot_advance_from_ok_button(self) -> None:
        """Keep a migration without recipients inactive and its selection empty."""
        empty = ProfileMigrationView(lambda: None, lambda: None, [], self.source, '#123456')
        empty.setParent(self.view)
        selected = QSignalSpy(empty.contacts_selected)
        empty.store_selected_contacts()
        empty._update_ok_button()
        self.assertEqual(empty.contact_list.count(), 0)
        self.assertEqual(empty.selected_contacts, ())
        self.assertIsNone(empty.profile_choice)
        self.assertFalse(empty.ok_button.isEnabled())
        self.assertEqual(empty.ok_button.property('readyToSend'), 'false')
        empty.ok_button.click()
        self.assertEqual(selected.count(), 0)

    def test_profile_step_excludes_source_key_and_requires_a_fresh_choice(self) -> None:
        """Disable contact-step readiness and embed an unselected destination chooser."""
        self.view.contact_list.selectAll()
        self.view.submit()
        contacts = self.view.selected_contacts
        self.view.show_profile_selection(self.profiles)
        dialog = self.view._profile_selection
        assert dialog is not None
        self.assertIs(dialog.parentWidget(), self.view._content)
        self.assertIs(self.view._content.currentWidget(), dialog)
        self.assertEqual(dialog.windowTitle(), 'Select New Profile for Migration')
        self.assertEqual(self.view._title.text(), dialog.windowTitle())
        self.assertEqual(dialog.windowType(), Qt.WindowType.Widget)
        self.assertEqual(dialog.sizePolicy().horizontalPolicy(), QSizePolicy.Policy.Expanding)
        self.assertEqual(dialog.sizePolicy().verticalPolicy(), QSizePolicy.Policy.Expanding)
        self.assertEqual(dialog.profile_combo.count(), 2)
        self.assertEqual(dialog.profile_combo.findData(self.source.public_bytes_raw.hex()), -1)
        self.assertEqual(dialog.profile_combo.itemData(1), self.destination.public_bytes_raw.hex())
        self.assertIsNone(dialog.profile_combo.currentData())
        self.assertIsNone(self.view.profile_choice)
        self.assertFalse(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
        self.assertEqual(self.view.selected_contacts, contacts)

    def test_existing_destination_submission_uses_the_selected_profile_key(self) -> None:
        """Emit only the destination signal after an explicit valid profile selection."""
        self.view.contact_list.selectAll()
        self.view.store_selected_contacts()
        contacts = self.view.selected_contacts
        self.view.show_profile_selection(self.profiles)
        dialog = self.view._profile_selection
        assert dialog is not None
        selected = QSignalSpy(self.view.contacts_selected)
        profile  = QSignalSpy(self.view.profile_selected)
        accepted = QSignalSpy(dialog.accepted)
        self.view.submit()
        self.assertEqual(profile.count(), 0)
        dialog.existing_radio.click()
        self.view.submit()
        self.assertEqual(profile.count(), 0)
        dialog.profile_combo.setCurrentIndex(1)
        choice = ContactProfileChoice(existing_profile_id=self.destination.public_bytes_raw.hex())
        self.assertEqual(self.view.profile_choice, choice)
        self.assertTrue(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'true')

        QTest.mouseClick(self.view.ok_button, Qt.MouseButton.LeftButton)
        self.assertEqual(profile.count(), 1)
        self.assertEqual(selected.count(), 0)
        self.assertEqual(accepted.count(), 0)
        self.assertEqual(self.view.selected_contacts, contacts)
        dialog.profile_combo.setCurrentIndex(0)
        self.assertIsNone(self.view.profile_choice)
        self.assertFalse(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
        self.view.submit()
        self.assertEqual(profile.count(), 1)

    def test_new_profile_names_reserve_source_name_and_reject_invalid_choices(self) -> None:
        """Reserve every supplied name even though the source is absent as a destination."""
        self.view.show_profile_selection(self.profiles)
        dialog = self.view._profile_selection
        assert dialog is not None
        profile = QSignalSpy(self.view.profile_selected)
        dialog.new_radio.click()
        for name in ('', '   ', 'Bad\x01name', '  wOrK  ', 'PERSONAL'):
            with self.subTest(name=name):
                dialog.name_input.setText(name)
                self.assertIsNone(self.view.profile_choice)
                self.assertFalse(self.view.ok_button.isEnabled())
                self.assertEqual(self.view.ok_button.property('readyToSend'), 'false')
                self.view.submit()
                self.assertEqual(profile.count(), 0)
        dialog.name_input.setText('  New Work  ')
        self.assertEqual(self.view.profile_choice, ContactProfileChoice(new_profile_name='New Work'))
        self.assertTrue(self.view.ok_button.isEnabled())
        QTest.mouseClick(self.view.ok_button, Qt.MouseButton.LeftButton)
        self.assertEqual(profile.count(), 1)

    def test_missing_source_in_snapshot_does_not_remove_a_valid_destination(self) -> None:
        """Keep supplied destinations when the current source is absent from the snapshot."""
        self.view.show_profile_selection([self.profiles[0]])
        dialog = self.view._profile_selection
        assert dialog is not None
        self.assertEqual(dialog.profile_combo.count(), 2)
        dialog.existing_radio.click()
        dialog.profile_combo.setCurrentIndex(1)
        self.assertEqual(self.view.profile_choice,
                         ContactProfileChoice(existing_profile_id=self.destination.public_bytes_raw.hex()))
        self.assertTrue(self.view.ok_button.isEnabled())

    def test_source_only_snapshot_requires_an_explicit_new_profile(self) -> None:
        """Prevent migration back to the only existing profile without blocking a new one."""
        self.view.show_profile_selection([self.profiles[1]])
        dialog = self.view._profile_selection
        assert dialog is not None
        self.assertEqual(dialog.profile_combo.count(), 1)
        dialog.existing_radio.click()
        self.assertIsNone(self.view.profile_choice)
        self.assertFalse(self.view.ok_button.isEnabled())
        dialog.new_radio.click()
        dialog.name_input.setText('New profile')
        self.assertEqual(self.view.profile_choice, ContactProfileChoice(new_profile_name='New profile'))
        self.assertTrue(self.view.ok_button.isEnabled())

    def test_cancel_and_help_callbacks_work_in_both_steps_without_submitting(self) -> None:
        """Keep cancellation and help independent of either migration selection signal."""
        selected = QSignalSpy(self.view.contacts_selected)
        profile  = QSignalSpy(self.view.profile_selected)
        for step in ('contacts', 'profiles'):
            with self.subTest(step=step):
                if step == 'profiles':
                    self.view.show_profile_selection(self.profiles)
                QTest.mouseClick(self.view.cancel_button, Qt.MouseButton.LeftButton)
                QTest.mouseClick(self.view.help_button, Qt.MouseButton.LeftButton)
        self.assertEqual(self.actions, ['cancel', 'help', 'cancel', 'help'])
        self.assertEqual(selected.count(), 0)
        self.assertEqual(profile.count(), 0)

    def test_dismiss_info_closes_profile_help_without_changing_choices(self) -> None:
        """Allow help dismissal before the chooser exists and close its real popover later."""
        self.view.dismiss_info()
        self.view.show_profile_selection(self.profiles)
        self.app.processEvents()
        dialog = self.view._profile_selection
        assert dialog is not None
        dialog.existing_radio.click()
        dialog.profile_combo.setCurrentIndex(1)
        choice = self.view.profile_choice
        QTest.mouseClick(dialog.existing_help, Qt.MouseButton.LeftButton)
        self.assertIsNotNone(dialog._info.popover)
        self.assertTrue(dialog._info.is_open_for(dialog.existing_help))
        self.view.dismiss_info()
        self.assertIsNone(dialog._info.popover)
        self.assertEqual(self.view.profile_choice, choice)
        self.assertTrue(self.view.ok_button.isEnabled())
        self.view.dismiss_info()
        self.assertIsNone(dialog._info.popover)

    def test_accent_changes_reach_contact_rows_and_destination_without_resetting(self) -> None:
        """Restyle both steps while retaining selected contacts and destination identity."""
        self.view.contact_list.selectAll()
        self.view.store_selected_contacts()
        contacts = self.view.selected_contacts
        self.view.set_accent_color('#abcdef')
        self.assertEqual(self.view._accent_color, '#abcdef')
        self.assertEqual(self.view.help_button.objectName(), 'profileMigrationHelpButton')
        self.assertIn('#abcdef', self.view.help_button.styleSheet())
        delegate = self.view.contact_list.itemDelegate()
        if not isinstance(delegate, RecipientListDelegate):
            self.fail('Contact rows must use the recipient-list delegate')
        provider = delegate._accent_color_provider
        assert provider is not None
        self.assertEqual(provider(), '#abcdef')
        self.assertEqual(len(self.view.contact_list.selectedItems()), 2)
        self.view.show_profile_selection(self.profiles)
        dialog = self.view._profile_selection
        assert dialog is not None
        self.assertIn('#abcdef', dialog.existing_help.styleSheet())
        dialog.existing_radio.click()
        dialog.profile_combo.setCurrentIndex(1)
        choice = self.view.profile_choice

        self.view.set_accent_color('#fedcba')
        self.assertEqual(provider(), '#fedcba')
        for button in (self.view.help_button, dialog.existing_help, dialog.new_help):
            with self.subTest(button=button.objectName()):
                self.assertIn('#fedcba', button.styleSheet())
        self.assertEqual(self.view.profile_choice, choice)
        self.assertEqual(self.view.selected_contacts, contacts)
        self.assertTrue(self.view.ok_button.isEnabled())
        self.assertEqual(self.view.ok_button.property('readyToSend'), 'true')
