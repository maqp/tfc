"""Test profile policy drafts, weekday identity and stored timezone preservation."""

import os
import unittest

from dataclasses import replace
from typing import cast
from zoneinfo import ZoneInfo

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt, QTime
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QCheckBox, QDialogButtonBox, QLabel, QLineEdit, QTimeEdit, QWidget

from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.entities.profile import ProfileScheduleRow
from src.gui.common.theme.colors import accent_palette
from src.gui.transmitter.profile_settings_dialog import ProfileSettingsDialog, TIMEZONE_CHOICES, TimezoneComboBox, WEEKDAYS


class TestTimezoneComboBox(unittest.TestCase):
    """Keep all timezone choices bound to their full IANA identifiers."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for popup input."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare a selector with a known DST-aware zone."""
        self.owner = QWidget()
        self.selector = TimezoneComboBox('Europe/Helsinki', self.owner)

    def tearDown(self) -> None:
        """Close native popup surfaces before destroying their owner."""
        self.selector.hidePopup()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_ordered_offsets_retain_valid_iana_zone_bindings(self) -> None:
        """All 24 labels retain the correct timezone data rather than saving their display text."""
        self.assertEqual(self.selector.count(), 24)
        self.assertEqual([offset for offset, _, _ in TIMEZONE_CHOICES], list(range(-11, 13)))
        self.assertTrue(self.selector.itemText(0).startswith('UTC−11:00'))
        self.assertTrue(self.selector.itemText(23).startswith('UTC+12:00'))
        self.assertIn('EST/EDT', self.selector.itemText(self.selector.findData('America/New_York')))
        self.assertEqual(self.selector.timezone_name(), 'Europe/Helsinki')
        self.assertTrue(cast(QLineEdit, self.selector.lineEdit()).isReadOnly())
        for index, (_, city, zone) in enumerate(TIMEZONE_CHOICES):
            with self.subTest(zone=zone):
                self.assertIn(city, self.selector.itemText(index))
                self.assertEqual(self.selector.itemData(index), zone)
                self.assertEqual(ZoneInfo(zone).key, zone)

    def test_accent_change_updates_popup_highlight_without_changing_zone(self) -> None:
        """Local popup styling follows the chosen accent without modifying policy."""
        previous = self.selector.view().styleSheet()
        self.selector.set_accent_color('#e53b56')
        expected = accent_palette('#e53b56')[2]
        self.assertNotEqual(self.selector.view().styleSheet(), previous)
        self.assertIn(f'selection-background-color: {expected}', self.selector.view().styleSheet())
        self.assertEqual(self.selector.timezone_name(), 'Europe/Helsinki')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_primary_release_opens_popup_and_other_display_events_leave_it_closed(self) -> None:
        """The read-only text opens on primary release, without accepting press or unrelated events as a selection."""
        self.owner.show()
        self.selector.resize(440, 40)
        self.selector.show()
        self.app.processEvents()
        line_edit = cast(QLineEdit, self.selector.lineEdit())
        QTest.mouseClick(line_edit, Qt.MouseButton.RightButton)
        self.assertFalse(self.selector.view().isVisible())
        QTest.mouseDClick(line_edit, Qt.MouseButton.LeftButton)
        self.assertFalse(self.selector.view().isVisible())
        QTest.keyClicks(line_edit, 'changed')
        self.assertEqual(self.selector.timezone_name(), 'Europe/Helsinki')
        QTest.mousePress(line_edit, Qt.MouseButton.LeftButton)
        self.assertFalse(self.selector.view().isVisible())
        QTest.mouseRelease(line_edit, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        self.assertTrue(self.selector.view().isVisible())
        self.selector.hidePopup()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_custom_zone_survives_until_explicit_choice(self) -> None:
        """An existing non-menu zone must survive an unrelated profile save."""
        selector = TimezoneComboBox('Asia/Kolkata', self.owner)
        self.assertEqual(selector.count(), 24)
        self.assertEqual(selector.currentIndex(), -1)
        self.assertEqual(selector.currentText(), 'Current: Asia/Kolkata')
        self.assertEqual(selector.timezone_name(), 'Asia/Kolkata')
        selector.setCurrentIndex(selector.findData('America/New_York'))
        self.assertEqual(selector.timezone_name(), 'America/New_York')
        self.assertNotEqual(selector.timezone_name(), self.selector.timezone_name())


class TestProfileSettingsDialog(unittest.TestCase):
    """Keep each weekday's schedule associated with its own profile draft."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for real dialog controls."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Populate seven deliberately distinct Monday-first schedule rows."""
        self.owner = QWidget()
        self.rows = tuple(ProfileScheduleRow(index % 2 == 0, 60 * index + 13, 60 * index + 47)
                          for index in range(7))
        self.profile = ProfileDisplay(profile_pub_key='11' * 32, name='<b>Work</b>',
                                      onion_address='a' * 56, truncated_address='U:aaaaa', active=True,
                                      desired_online=False, bring_online_on_login=True,
                                      timezone_name='Europe/Helsinki', schedule=self.rows)
        self.dialog = ProfileSettingsDialog(self.profile, self.owner, accent_color='#e53b56')

    def tearDown(self) -> None:
        """Destroy both drafts and all policy controls with their owner."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_snapshot_populates_metadata_and_each_weekday(self) -> None:
        """Name, login flag, timezone and distinct daily intervals must come from the same snapshot."""
        self.assertEqual(self.dialog.windowTitle(), 'Profile Settings — <b>Work</b>')
        self.assertFalse(self.dialog.isModal())
        self.assertEqual(self.dialog.profile_name.text(), '<b>Work</b>')
        card = cast(QWidget, self.dialog.profile_name.parentWidget())
        self.assertEqual(card.property('role'), 'settingsGroupCard')
        labels = self.dialog.findChildren(QLabel)
        self.assertEqual(labels[0].text(), 'Profile name')
        self.assertEqual([label.text() for label in labels if label.text() in WEEKDAYS], list(WEEKDAYS))
        self.assertTrue(self.dialog.bring_online_on_login.isChecked())
        self.assertEqual(self.dialog.timezone_name.timezone_name(), 'Europe/Helsinki')
        self.assertEqual(self.dialog.schedule, self.rows)
        self.assertIn(accent_palette('#e53b56')[2], self.dialog.timezone_name.view().styleSheet())
        for index, (enabled, start, stop) in enumerate(self.dialog._schedule_rows):
            self.assertIsInstance(enabled, QCheckBox)
            self.assertIsInstance(start, QTimeEdit)
            self.assertEqual(start.displayFormat(), 'HH:mm')
            self.assertEqual(start.time(), QTime(index, 13))
            self.assertEqual(stop.time(), QTime(index, 47))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_separate_profile_drafts_do_not_share_controls_or_policy(self) -> None:
        """Editing Work must not overwrite a separately displayed Friends profile or either source snapshot."""
        friends_rows = (ProfileScheduleRow(False, 0, 1439),) * 7
        friends = replace(self.profile, profile_pub_key='22' * 32, name='Friends',
                          bring_online_on_login=False, timezone_name='Asia/Kolkata', schedule=friends_rows)
        other = ProfileSettingsDialog(friends, self.owner)
        self.dialog.profile_name.setText('  Renamed Work  ')
        self.dialog.bring_online_on_login.click()
        self.dialog.timezone_name.setCurrentIndex(self.dialog.timezone_name.findData('America/New_York'))
        self.dialog._schedule_rows[0][1].setTime(QTime(23, 59))
        self.assertEqual(self.dialog.profile_name.text(), '  Renamed Work  ')
        self.assertEqual(other.profile_name.text(), 'Friends')
        self.assertFalse(other.bring_online_on_login.isChecked())
        self.assertEqual(other.timezone_name.timezone_name(), 'Asia/Kolkata')
        self.assertEqual(other.schedule, friends_rows)
        self.assertEqual(self.profile.name, '<b>Work</b>')
        self.assertEqual(self.profile.schedule, self.rows)
        self.assertTrue(self.profile.bring_online_on_login)
        self.assertEqual(friends.schedule, friends_rows)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_schedule_exports_all_weekdays_and_preserves_overnight_equal_time_rows(self) -> None:
        """Policy export must keep order, midnight boundaries and enabled flags without reinterpreting intervals."""
        expected = (ProfileScheduleRow(True, 1439, 0), ProfileScheduleRow(True, 480, 480),
                    ProfileScheduleRow(False, 0, 1439), *self.rows[3:])
        for (enabled, start, stop), row in zip(self.dialog._schedule_rows, expected):
            enabled.setChecked(row.enabled)
            start.setTime(QTime(row.start_minute // 60, row.start_minute % 60))
            stop.setTime(QTime(row.stop_minute // 60, row.stop_minute % 60))
        self.assertEqual(self.dialog.schedule, expected)
        self.assertEqual(self.profile.schedule, self.rows)

    def test_save_and_cancel_emit_only_their_own_outcome(self) -> None:
        """Save requests owner persistence once; Cancel cannot emit the same request."""
        for save in (False, True):
            with self.subTest(save=save):
                dialog = ProfileSettingsDialog(self.profile, self.owner)
                accepted, rejected = QSignalSpy(dialog.accepted), QSignalSpy(dialog.rejected)
                buttons = cast(QDialogButtonBox, dialog.findChild(QDialogButtonBox))
                action = QDialogButtonBox.StandardButton.Save if save else QDialogButtonBox.StandardButton.Cancel
                buttons.button(action).click()
                self.assertEqual(accepted.count(), int(save))
                self.assertEqual(rejected.count(), int(not save))
                self.assertEqual(dialog.schedule, self.rows)
