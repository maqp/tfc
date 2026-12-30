"""Test explicit profile identity selection and dedicated/shared profile explanations."""

import os
import unittest

from typing import cast

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.profile import MAX_PROFILE_NAME_CHARS
from src.gui.common.theme.colors import LIGHT, TEXT_CAUTION
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import ContactProfileChoice, SelectProfileDialog
from tests.factories import nick_to_profile_pub_key


class TestSelectProfileDialog(unittest.TestCase):
    """Choose a stable profile identity without inheriting sidebar selection or stale field values."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for radio changes and anchored help."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Supply two real profile summaries with deliberately different stable keys."""
        self.owner = QWidget()
        shared_key = nick_to_profile_pub_key('Shared')
        other_key = nick_to_profile_pub_key('Other')
        self.profiles = [ProfileDisplay(shared_key.public_bytes_raw.hex(), 'Shared', shared_key.onion_address, 'shared', False, True,
                                        True, 'UTC', ()),
                         ProfileDisplay(other_key.public_bytes_raw.hex(), 'Other', other_key.onion_address, 'other', True, False,
                                        False, 'UTC', ())]
        self.dialog = SelectProfileDialog(self.owner, self.profiles, '#123456')

    def tearDown(self) -> None:
        """Release the form and any owned help surfaces."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_form_proposes_new_profile_without_selecting_an_existing_identity(self) -> None:
        """Offer a dedicated profile while requiring its name before advancing."""
        self.assertEqual(self.dialog.windowTitle(), 'Select Profile For New Contact')
        self.assertFalse(self.dialog.existing_radio.isChecked())
        self.assertTrue(self.dialog.new_radio.isChecked())
        self.assertEqual(self.dialog.profile_combo.currentText(), 'Select Profile')
        self.assertIsNone(self.dialog.profile_combo.currentData())
        self.assertFalse(self.dialog.profile_combo.isEnabled())
        self.assertTrue(self.dialog.name_input.isEnabled())
        self.assertEqual(self.dialog.name_input.text(), '')
        self.assertIsNone(self.dialog.choice)
        self.assertFalse(self.dialog.can_submit)

    def test_accent_change_preserves_choice_and_visible_radio_rings(self) -> None:
        """Restyling selected and unselected controls cannot change their stable profile binding."""
        self.dialog.existing_radio.click()
        self.dialog.profile_combo.setCurrentIndex(2)
        self.dialog.set_accent_color('#abcdef')
        self.assertEqual(self.dialog.choice, ContactProfileChoice(existing_profile_id=self.profiles[1].profile_pub_key))
        for radio in (self.dialog.existing_radio, self.dialog.new_radio):
            self.assertIn(f'border: 2px solid {LIGHT}', radio.styleSheet())
            self.assertIn('#abcdef', radio.styleSheet())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_switching_options_uses_only_the_active_identity_input(self) -> None:
        """A retained existing profile and retained new name cannot leak into each other's choice."""
        self.dialog.existing_radio.click()
        self.dialog.profile_combo.setCurrentIndex(1)
        self.dialog.new_radio.click()
        self.assertFalse(self.dialog.profile_combo.isEnabled())
        self.assertTrue(self.dialog.name_input.isEnabled())
        self.assertIsNone(self.dialog.choice)
        self.dialog.name_input.setText('  Dedicated  ')
        self.assertEqual(self.dialog.choice, ContactProfileChoice(new_profile_name='Dedicated'))
        self.dialog.existing_radio.click()
        self.assertFalse(self.dialog.name_input.isEnabled())
        self.assertEqual(self.dialog.choice, ContactProfileChoice(existing_profile_id=self.profiles[0].profile_pub_key))

    def test_help_explains_each_profile_kind_and_dismisses_without_selecting_it(self) -> None:
        """Dedicated-profile limits and shared-profile exposure are shown on the requested anchor only."""
        self.dialog.resize(720, 400)
        self.dialog.show()
        self.app.processEvents()
        for button, title, warning in ((self.dialog.existing_help, 'Shared profile', 'they still know the address'),
                                        (self.dialog.new_help, 'Dedicated profile', "Can't join groups")):
            with self.subTest(title=title):
                button.click()
                popover = self.dialog._info.popover
                self.assertIsNotNone(popover)
                self.assertTrue(self.dialog._info.is_open_for(button))
                texts = [label.text() for label in popover.findChildren(QLabel)]
                self.assertIn(title, texts)
                self.assertTrue(any(warning in text for text in texts))
                self.assertLess(popover.height(), self.dialog.height())
                QTest.mouseClick(popover, Qt.MouseButton.LeftButton, pos=QPoint(25, 30))
                self.assertIsNone(self.dialog._info.popover)
                self.assertIsNone(self.dialog.choice)

    def test_dedicated_help_fits_minimum_panel_and_can_be_explicitly_dismissed(self) -> None:
        """Leaving a workflow step closes its information surface without submitting a choice."""
        self.dialog.resize(520, 300)
        self.dialog.show()
        self.app.processEvents()
        self.dialog.new_help.click()
        self.assertLessEqual(self.dialog._info.popover.geometry().bottom(), self.dialog.height())
        self.dialog.dismiss_info()
        self.assertIsNone(self.dialog._info.popover)
        self.dialog.dismiss_info()
        self.assertFalse(self.dialog.can_submit)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_existing_choice_retains_exact_key_and_advances_only_when_complete(self) -> None:
        """Choosing Other cannot advance using Shared's key or the placeholder item."""
        accepted = QSignalSpy(self.dialog.accepted)
        enabled = QSignalSpy(self.dialog.ok_enabled_changed)
        self.dialog.submit()
        self.dialog.existing_radio.click()
        self.dialog.submit()
        self.assertEqual(accepted.count(), 0)
        self.dialog.profile_combo.setCurrentIndex(2)
        self.assertTrue(self.dialog.can_submit)
        self.assertEqual(enabled.at(enabled.count() - 1), [True])
        self.assertEqual(self.dialog.choice, ContactProfileChoice(existing_profile_id=self.profiles[1].profile_pub_key))
        self.assertNotEqual(cast(ContactProfileChoice, self.dialog.choice).existing_profile_id,
                            self.profiles[0].profile_pub_key)
        self.dialog.submit()
        self.assertEqual(accepted.count(), 1)

    def test_no_active_option_cannot_submit_retained_identity_values(self) -> None:
        """Require an active option even when both identity inputs retain valid values."""
        self.dialog.name_input.setText('Dedicated')
        self.dialog.existing_radio.click()
        self.dialog.profile_combo.setCurrentIndex(1)

        accepted = QSignalSpy(self.dialog.accepted)
        enabled  = QSignalSpy(self.dialog.ok_enabled_changed)

        self.dialog._radio_group.setExclusive(False)
        self.dialog.existing_radio.setChecked(False)

        self.assertFalse(self.dialog.existing_radio.isChecked())
        self.assertFalse(self.dialog.new_radio.isChecked())
        self.assertFalse(self.dialog.profile_combo.isEnabled())
        self.assertFalse(self.dialog.name_input.isEnabled())
        self.assertIsNone(self.dialog.choice)
        self.assertFalse(self.dialog.can_submit)
        self.assertEqual(enabled.at(enabled.count() - 1), [False])

        self.dialog.submit()
        self.assertEqual(accepted.count(), 0)

    def test_new_names_reject_invalid_and_casefolded_collisions_before_acceptance(self) -> None:
        """Blank, control-character and existing names cannot advance as a new profile."""
        accepted = QSignalSpy(self.dialog.accepted)
        self.dialog.new_radio.click()
        for name in ('', '   ', 'Bad\x01name'):
            with self.subTest(name=name):
                self.dialog.name_input.setText(name)
                self.assertIsNone(self.dialog.choice)
                self.assertTrue(self.dialog.name_warning.isHidden())
                self.dialog.submit()
                self.assertEqual(accepted.count(), 0)
        self.dialog.name_input.setText('  sHaReD  ')
        self.assertEqual(self.dialog.name_warning.text(), 'Profile "sHaReD" already exists.')
        self.assertEqual(self.dialog.name_warning.textFormat(), Qt.TextFormat.PlainText)
        self.assertIn(TEXT_CAUTION, self.dialog.name_warning.styleSheet())
        self.assertFalse(self.dialog.name_warning.isHidden())
        self.assertFalse(self.dialog.can_submit)
        self.dialog.submit()
        self.assertEqual(accepted.count(), 0)
        self.dialog.existing_radio.click()
        self.dialog.profile_combo.setCurrentIndex(1)
        self.assertTrue(self.dialog.name_warning.isHidden())
        self.assertTrue(self.dialog.can_submit)
        self.dialog.new_radio.click()
        self.dialog.name_input.setText('  New identity  ')
        self.assertTrue(self.dialog.name_warning.isHidden())
        self.assertEqual(self.dialog.choice, ContactProfileChoice(new_profile_name='New identity'))
        self.dialog.submit()
        self.assertEqual(accepted.count(), 1)

    def test_empty_profile_snapshot_allows_only_an_explicit_new_profile(self) -> None:
        """A user with no profiles cannot choose a fabricated existing identity."""
        empty = SelectProfileDialog(self.owner, [])
        empty.existing_radio.click()
        self.assertIsNone(empty.choice)
        empty.new_radio.click()
        empty.name_input.setText('First profile')
        self.assertEqual(empty.choice, ContactProfileChoice(new_profile_name='First profile'))

    def test_oversized_name_edit_preserves_draft_and_reports_rejection(self) -> None:
        """Keep the complete name when typing beyond the profile name limit."""
        name = 'a' * MAX_PROFILE_NAME_CHARS
        self.dialog.name_input.setText(name)
        enabled = QSignalSpy(self.dialog.ok_enabled_changed)
        QTest.keyClicks(self.dialog.name_input, 'b')
        self.assertEqual(self.dialog.name_input.text(), name)
        self.assertEqual(self.dialog.name_warning.text(),
                         f'Profile names must be printable and at most {MAX_PROFILE_NAME_CHARS} characters.')
        self.assertFalse(self.dialog.name_warning.isHidden())
        self.assertEqual(enabled.at(enabled.count() - 1), [False])
