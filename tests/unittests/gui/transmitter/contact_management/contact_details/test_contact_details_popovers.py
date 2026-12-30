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

from dataclasses import replace
from typing import cast, ClassVar

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QColor, QValidator
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLayout, QLayoutItem, QPushButton, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.common.statics import FileReceptionMode, KexMethod
from src.common.types_custom import IntSelfDestructMsgTimer
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.theme.colors import DANGER, TEXT_DANGER, TEXT_NORMAL
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import (
    ContactSettingsCard,
    ContactSettingsSnapshot,
    KeyExchangeMethodPopover,
)
from src.gui.transmitter.settings.settings_cancel_popover import SettingsCancelPopover
from src.gui.transmitter.settings.settings_controls import SettingsToggleSwitch
from src.gui.transmitter.settings.settings_models import SettingChangePreview
from src.gui.transmitter.statics import NICK_MAX_LENGTH
from tests.factories import create_contact


class TestContactDetailsPopovers(unittest.TestCase):
    """Exercise contact drafts and requests without substituting backend authorization."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain one application for native controls and clipboard access."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Show a real contact editor and preserve the user's clipboard."""
        self.clipboard_text = self.app.clipboard().text()
        self.owner = QWidget()
        self.owner.resize(1100, 700)
        self.owner.show()
        self.contact = contact_display_from_contact(create_contact())
        self.popover = ContactSettingsCard(self.owner, self.contact, '#cc6699')
        self.popover.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Restore the clipboard and release all child popovers."""
        self.app.clipboard().setText(self.clipboard_text)
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_settings_show_draft_controls_and_copy_action_without_revealing_address(self) -> None:
        """Keep account copying beside the nickname and distinguish destructive actions."""
        self.assertEqual(ContactSettingsSnapshot.from_contact(self.contact),
                         ContactSettingsSnapshot('Alice', True, FileReceptionMode.ACCEPT_AUTOMATICALLY, True, False))
        self.assertEqual(self.popover.windowFlags() & Qt.WindowType.WindowType_Mask, Qt.WindowType.Widget)
        self.assertEqual(self.popover.nick, 'Alice')
        result = cast(tuple[QValidator.State, str, int],
                      self.popover._nick.validator().validate('N' * (NICK_MAX_LENGTH + 1), 0))
        self.assertEqual(result[0], QValidator.State.Invalid)
        nick_row = self.popover._nick.parentWidget()
        self.assertIsInstance(nick_row, QWidget)
        assert isinstance(nick_row, QWidget)
        self.assertEqual(nick_row.objectName(), 'contactSettingsNickRow')
        self.assertIs(self.popover._copy_address_button.parentWidget(), nick_row)
        self.assertEqual(self.popover._copy_address_button.text(), 'Copy Address')
        self.assertEqual(self.popover._copy_address_button.property('role'), 'neutralAction')
        layout = self.popover.layout()
        self.assertIsNotNone(layout)
        item = cast(QLayout, layout).itemAt(1)
        self.assertIsNotNone(item)
        self.assertIs(cast(QLayoutItem, item).widget(), self.popover._scroll)
        self.assertTrue(self.popover._scroll.widgetResizable())
        self.assertNotIn(self.contact.address, [label.text() for label in self.popover.findChildren(QLabel)])
        self.assertNotIn('Show', [button.text() for button in self.popover.findChildren(QPushButton)])
        for switch in (self.popover._log_messages, self.popover._notifications):
            with self.subTest(control=switch):
                self.assertIsInstance(switch, SettingsToggleSwitch)
                self.assertTrue(switch.isChecked())
                image = switch.grab().toImage()
                scale = image.devicePixelRatio()
                self.assertEqual(image.pixelColor(round(27 * scale), round(14 * scale)), QColor('#cc6699'))
        for button in (self.popover.start_key_exchange_button, self.popover.export_logs_button,
                       self.popover.remove_logs_button, self.popover.remove_contact_button):
            with self.subTest(action=button.text()):
                self.assertEqual(button.property('role'), 'neutralAction')
                self.assertEqual(button.property('variant'), 'danger')
        export_button, remove_button = self.popover.export_logs_button, self.popover.remove_logs_button
        self.assertIs(export_button.parentWidget(), remove_button.parentWidget())
        self.assertEqual(export_button.y(), remove_button.y())
        self.assertLess(export_button.x(), remove_button.x())
        self.assertIs(self.popover.save_button, self.popover._save_button)

    def test_key_exchange_description_renders_contact_name_literally(self) -> None:
        """Explain replacement timing without interpreting a nickname as rich text."""
        selector = KeyExchangeMethodPopover(self.owner, '<b>Alice</b>')
        selector.show()
        self.app.processEvents()
        description = selector.findChild(QLabel, 'mutedLabel')
        self.assertIsInstance(description, QLabel)
        assert isinstance(description, QLabel)
        self.assertEqual(description.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(description.text(),
                         "Choose the replacement key-exchange method for '<b>Alice</b>'. "
                         'Existing keys remain active until the selected replacement is actually started.')
        self.assertEqual(selector.width(), selector.POPOVER_WIDTH)
        self.assertEqual(selector.preferred_arrow_x(), selector.ARROW_MARGIN)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Draft edits and requests                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_save_requests_owner_commit_without_accepting_or_mutating_contact(self) -> None:
        """Retain the visible draft until its owner authorizes and persists the change."""
        save = QSignalSpy(self.popover.save_requested)
        accepted = QSignalSpy(self.popover.accepted)
        self.popover.focus_nick()
        self.assertTrue(self.popover._nick.hasFocus())
        self.assertEqual(self.popover._nick.selectedText(), 'Alice')
        QTest.keyClicks(self.popover._nick, '  Renamed  ')
        QTest.mouseClick(self.popover.save_button, Qt.MouseButton.LeftButton)
        self.assertEqual(save.count(), 1)
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(self.popover.isVisible())
        self.assertEqual(self.popover.nick, '  Renamed  ')
        self.assertEqual(self.contact.nick, 'Alice')
        self.assertEqual(self.popover.protected_setting_changes(),
                         (SettingChangePreview('Nickname', 'Alice', 'Renamed'),))
        self.popover.set_status('<b>Authentication failed</b>')
        self.assertEqual(self.popover._status.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.popover._status.text(), '<b>Authentication failed</b>')

    def test_cancel_rejects_settings_without_saving(self) -> None:
        """Discard the draft through the actual Cancel control without emitting Save."""
        save = QSignalSpy(self.popover.save_requested)
        rejected = QSignalSpy(self.popover.rejected)
        cancel = next(button for button in self.popover.findChildren(ActionButton) if button.text() == 'Cancel')
        QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
        self.assertEqual(save.count(), 0)
        self.assertEqual(rejected.count(), 1)
        self.assertFalse(self.popover.isVisible())

    def test_cancel_confirmation_keeps_draft_and_restores_validation_state(self) -> None:
        """Keep unsaved edits and the original Save availability after declining discard."""
        save     = QSignalSpy(self.popover.save_requested)
        rejected = QSignalSpy(self.popover.rejected)
        for save_enabled in (True, False):
            with self.subTest(save_enabled=save_enabled):
                self.popover._nick.setText('Renamed')
                self.popover.save_button.setEnabled(save_enabled)
                QTest.mouseClick(self.popover._cancel_button, Qt.MouseButton.LeftButton)
                confirmation = self.popover._cancel_popover
                assert isinstance(confirmation, SettingsCancelPopover)
                self.assertTrue(confirmation.isVisible())
                self.assertFalse(self.popover._scroll.isEnabled())
                self.assertFalse(self.popover._cancel_button.isEnabled())
                self.assertFalse(self.popover.save_button.isEnabled())
                self.assertIn('Renamed', [label.text() for label in confirmation.findChildren(QLabel)])
                self.popover._confirm_cancel()
                self.assertIs(self.popover._cancel_popover, confirmation)
                self.popover.resize(800, 600)
                self.app.processEvents()
                self.assertLessEqual(confirmation.width(), self.popover.width() - 16)
                self.assertEqual(confirmation.y(), self.popover._cancel_button.geometry().bottom() + 1)
                QTest.mouseClick(confirmation.no_button, Qt.MouseButton.LeftButton)
                self.assertIsNone(self.popover._cancel_popover)
                self.assertTrue(self.popover._scroll.isEnabled())
                self.assertTrue(self.popover._cancel_button.isEnabled())
                self.assertEqual(self.popover.save_button.isEnabled(), save_enabled)
                self.assertEqual(self.popover.nick, 'Renamed')
                self.assertTrue(self.popover.isVisible())
                self.assertEqual(rejected.count(), 0)
                self.assertEqual(save.count(), 0)
                self.assertEqual(self.contact.nick, 'Alice')

    def test_escape_keeps_confirmed_draft_and_yes_discards_without_saving(self) -> None:
        """Use Escape to request or decline discard, then explicitly abandon the draft."""
        save     = QSignalSpy(self.popover.save_requested)
        rejected = QSignalSpy(self.popover.rejected)
        self.popover._nick.setText('Renamed')
        QTest.keyClick(self.popover, Qt.Key.Key_Escape)
        confirmation = self.popover._cancel_popover
        assert isinstance(confirmation, SettingsCancelPopover)
        QTest.keyClick(self.popover, Qt.Key.Key_Escape)
        self.assertIsNone(self.popover._cancel_popover)
        self.assertTrue(self.popover.isVisible())
        self.assertEqual(self.popover.nick, 'Renamed')
        QTest.keyClick(self.popover, Qt.Key.Key_Left)
        QTest.keyClick(self.popover, Qt.Key.Key_Escape)
        confirmation = self.popover._cancel_popover
        assert isinstance(confirmation, SettingsCancelPopover)
        QTest.mouseClick(confirmation.yes_button, Qt.MouseButton.LeftButton)
        self.assertEqual(rejected.count(), 1)
        self.assertEqual(save.count(), 0)
        self.assertFalse(self.popover.isVisible())
        self.assertIsNone(self.popover._cancel_popover)
        self.assertEqual(self.contact.nick, 'Alice')

    def test_navigation_dismisses_open_cancel_confirmation(self) -> None:
        """Close a pending discard prompt when its contact card finishes."""
        self.popover._nick.setText('Renamed')
        QTest.mouseClick(self.popover._cancel_button, Qt.MouseButton.LeftButton)
        confirmation = self.popover._cancel_popover
        assert isinstance(confirmation, SettingsCancelPopover)
        self.popover.reject()
        self.assertFalse(confirmation.isVisible())
        self.assertIsNone(self.popover._cancel_popover)

    def test_overlong_nickname_disables_save_until_valid_edit(self) -> None:
        """Retain the nickname draft after rejection and permit a corrected edit."""
        self.popover._nick.setText('N' * NICK_MAX_LENGTH)
        QTest.keyClick(self.popover._nick, Qt.Key.Key_End)
        QTest.keyClicks(self.popover._nick, 'x')
        self.assertEqual(self.popover.nick, 'N' * NICK_MAX_LENGTH)
        self.assertFalse(self.popover.save_button.isEnabled())
        self.assertEqual(self.popover._status.text(),
                         f'Nicknames must be printable and at most {NICK_MAX_LENGTH} characters.')
        QTest.keyClick(self.popover._nick, Qt.Key.Key_Backspace)
        self.assertTrue(self.popover.save_button.isEnabled())
        self.assertEqual(self.popover._status.text(), '')
        self.assertEqual(self.contact.nick, 'Alice')

    def test_boolean_previews_capture_both_directions_and_ignore_unchanged_settings(self) -> None:
        """Build ordered old/new previews from each editor's captured original snapshot."""
        for previous in (True, False):
            with self.subTest(previous=previous):
                current_mode = FileReceptionMode.ACCEPT_AUTOMATICALLY if previous else FileReceptionMode.REJECT_AUTOMATICALLY
                contact = replace(self.contact, log_messages=previous, file_reception=current_mode,
                                  notifications=previous)
                editor = ContactSettingsCard(self.owner, contact, '#cc6699')
                editor.show()
                self.app.processEvents()
                self.assertEqual(editor.protected_setting_changes(), ())
                editor._nick.setText('  Alice  ')
                self.assertEqual(editor.protected_setting_changes(), ())
                for switch in (editor._log_messages, editor._notifications):
                    QTest.mouseClick(switch, Qt.MouseButton.LeftButton)
                editor._file_reception.setCurrentIndex(editor._file_reception.findData(int(FileReceptionMode.ACCEPT_MANUALLY)))
                self.assertEqual((editor.log_messages, editor.file_reception, editor.notifications),
                                 (not previous, FileReceptionMode.ACCEPT_MANUALLY, not previous))
                old, new = ('On', 'Off') if previous else ('Off', 'On')
                self.assertEqual(editor.protected_setting_changes(),
                                 (SettingChangePreview('Message logging', old, new),
                                  SettingChangePreview('File reception', current_mode.label, 'Accept manually'),
                                  SettingChangePreview('Unread messages counter', old, new)))
                editor.close()

    def test_blocking_toggle_stays_a_draft_until_save_and_accepts_confirmed_state(self) -> None:
        """Render danger colors for blocking without committing from the toggle itself."""
        save     = QSignalSpy(self.popover.save_requested)
        accepted = QSignalSpy(self.popover.accepted)
        toggle   = self.popover._block_contact_toggle
        self.assertTrue(toggle.isEnabled())
        self.assertFalse(toggle.isChecked())

        QTest.mouseClick(toggle, Qt.MouseButton.LeftButton)
        self.assertTrue(self.popover.is_blocked)
        self.assertEqual(self.popover._contact_blocking_label.text(), 'Contact is blocked')
        self.assertIn(f'color: {TEXT_DANGER};', self.popover._contact_blocking_label.styleSheet())
        image = toggle.grab().toImage()
        scale = image.devicePixelRatio()
        self.assertEqual(image.pixelColor(round(27 * scale), round(14 * scale)), QColor(DANGER))
        self.assertFalse(self.contact.is_blocked)
        self.assertEqual(save.count(), 0)
        self.assertEqual(self.popover.protected_setting_changes(),
                         (SettingChangePreview('Block contact', 'Off', 'On'),))

        QTest.mouseClick(self.popover.save_button, Qt.MouseButton.LeftButton)
        self.assertEqual(save.count(), 1)
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(self.popover.isVisible())
        self.assertFalse(self.contact.is_blocked)

        for confirmed in (False, True, False):
            with self.subTest(confirmed=confirmed):
                self.popover.set_contact_blocked(confirmed)
                self.assertEqual(toggle.isChecked(), confirmed)
                self.assertEqual(self.popover.is_blocked, confirmed)
                self.assertEqual(self.popover._contact_blocking_label.text(),
                                 'Contact is blocked' if confirmed else 'Contact is unblocked')
                color = TEXT_DANGER if confirmed else TEXT_NORMAL
                self.assertIn(f'color: {color};', self.popover._contact_blocking_label.styleSheet())
                self.assertEqual(save.count(), 1)
                self.assertFalse(self.contact.is_blocked)

    def test_timer_draft_requires_save_and_leaves_contact_unchanged(self) -> None:
        """Preview the one-minute test timer without committing it from the editor."""
        save     = QSignalSpy(self.popover.save_requested)
        accepted = QSignalSpy(self.popover.accepted)
        timer    = self.popover._self_destruct_msg_timer
        self.assertEqual(self.popover.self_destruct_msg_timer, 0)
        self.assertEqual(timer.currentText(), 'OFF')
        self.assertEqual(self.popover.protected_setting_changes(), ())

        minute_index = timer.findData(60)
        self.assertGreaterEqual(minute_index, 0)
        timer.setCurrentIndex(minute_index)
        self.assertEqual(self.popover.self_destruct_msg_timer, 60)
        self.assertEqual(self.popover.protected_setting_changes(),
                         (SettingChangePreview('Self-destructing messages', 'OFF', '1 minute'),))
        self.assertEqual(save.count(), 0)
        self.assertEqual(self.contact.self_destruct_msg_timer, 0)
        QTest.mouseClick(self.popover.save_button, Qt.MouseButton.LeftButton)
        self.assertEqual(save.count(), 1)
        self.assertEqual(accepted.count(), 0)
        self.assertTrue(self.popover.isVisible())
        self.assertEqual(self.contact.self_destruct_msg_timer, 0)

        timer.setCurrentIndex(timer.findData(0))
        self.assertEqual(self.popover.protected_setting_changes(), ())

    def test_existing_timers_can_be_disabled_and_custom_values_are_preserved(self) -> None:
        """Show a stored custom delay exactly and preview disabling either timer kind."""
        for seconds, label in ((60, '1 minute'), (61, '61 seconds')):
            with self.subTest(seconds=seconds):
                contact = replace(self.contact, self_destruct_msg_timer=IntSelfDestructMsgTimer(seconds))
                editor  = ContactSettingsCard(self.owner, contact, '#cc6699')
                editor.show()
                self.app.processEvents()
                timer = editor._self_destruct_msg_timer
                self.assertEqual(ContactSettingsSnapshot.from_contact(contact).self_destruct_msg_timer, seconds)
                self.assertEqual(editor.self_destruct_msg_timer, seconds)
                self.assertEqual(timer.currentText(), label)
                self.assertEqual(sum(timer.itemData(index) == seconds for index in range(timer.count())), 1)
                self.assertEqual(editor.protected_setting_changes(), ())

                timer.setCurrentIndex(timer.findData(0))
                self.assertEqual(editor.self_destruct_msg_timer, 0)
                self.assertEqual(editor.protected_setting_changes(),
                                 (SettingChangePreview('Self-destructing messages', label, 'OFF'),))
                self.assertEqual(contact.self_destruct_msg_timer, seconds)
                timer.setCurrentIndex(timer.findData(seconds))
                self.assertEqual(editor.protected_setting_changes(), ())
                editor.close()

    def test_contact_actions_and_clipboard_remain_bound_to_original_address(self) -> None:
        """Editing a nickname or another contact cannot retarget this editor's action requests."""
        other_contact = contact_display_from_contact(create_contact('Bob'))
        other = ContactSettingsCard(self.owner, other_contact, '#cc6699')
        other.show()
        self.popover._nick.setText('Bob')
        for button, signal in ((self.popover.start_key_exchange_button, self.popover.start_new_key_exchange_requested),
                               (self.popover.export_logs_button, self.popover.export_logs_requested),
                               (self.popover.remove_logs_button, self.popover.remove_logs_requested),
                               (self.popover.remove_contact_button, self.popover.remove_contact_requested),
                               (self.popover.change_address_button, self.popover.change_address_requested),
                               (self.popover.copy_address_button, self.popover.copy_address_requested)):
            with self.subTest(action=button.text()):
                requested = QSignalSpy(signal)
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.assertEqual(requested.count(), 1)
                self.assertEqual(requested.at(0), [self.contact.address])
        self.assertEqual(self.popover.contact_address, self.contact.address)
        self.assertEqual(other.contact_address, other_contact.address)
        self.popover.copy_contact_address()
        self.assertEqual(self.app.clipboard().text(), self.contact.address)
        other.copy_contact_address()
        self.assertEqual(self.app.clipboard().text(), other_contact.address)

    def test_method_choice_closes_before_emitting_exact_backend_method(self) -> None:
        """Emit only the selected method after acceptance and before deferred widget destruction."""
        for public_key, method in ((True, KexMethod.MLKEM1024_X448), (False, KexMethod.PSK)):
            with self.subTest(method=method):
                selector = KeyExchangeMethodPopover(self.owner, 'Alice')
                selector.show()
                selected = QSignalSpy(selector.method_selected)
                accepted = QSignalSpy(selector.accepted)
                visible_at_selection: list[bool] = []

                def record_selection(_method: str) -> None:
                    """Observe that acceptance precedes the owner's replacement request."""
                    visible_at_selection.append(selector.isVisible())

                selector.method_selected.connect(record_selection)
                button = selector.public_key_button if public_key else selector.psk_button
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.assertEqual(accepted.count(), 1)
                self.assertEqual(selected.count(), 1)
                self.assertEqual(selected.at(0), [method])
                self.assertEqual(visible_at_selection, [False])

    def test_method_cancel_does_not_choose_replacement(self) -> None:
        """Leave the existing key exchange untouched when the selector is canceled."""
        selector = KeyExchangeMethodPopover(self.owner, 'Alice')
        selector.show()
        selected = QSignalSpy(selector.method_selected)
        rejected = QSignalSpy(selector.rejected)
        QTest.mouseClick(selector.cancel_button, Qt.MouseButton.LeftButton)
        self.assertEqual(rejected.count(), 1)
        self.assertEqual(selected.count(), 0)


if __name__ == '__main__':
    unittest.main()
