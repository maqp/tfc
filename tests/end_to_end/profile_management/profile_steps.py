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

from pathlib import Path
from typing import Callable, Optional as O
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtGui import QContextMenuEvent, QGuiApplication
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialogButtonBox, QMenu, QPushButton

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.common.crypto.hybrid_key_exchange import user_uses_ml_kem_public_key
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.profile import MAX_PROFILE_NAME_CHARS
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.create_profile_popover import CreateProfilePopover
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_NEW_ACCOUNT_PAGE
from src.gui.transmitter.main_window.navigation_pane.add_menu import AddContactProfileOrGroupMenu
from src.gui.transmitter.profile_settings_dialog import ProfileSettingsDialog
from src.gui.transmitter.statics import ACCOUNT_CHUNK_SIZE, NICK_MAX_LENGTH
from tests.end_to_end.common.gui_input import check_action_password, commit_input_method_text, paste_text
from tests.end_to_end.common.hybrid_kex_worker import HybridJourney, publish, read_record
from tests.end_to_end.common.statics import User


# These methods run on FunctionalityJourney and use its live application windows.
# FunctionalityJourney supplies the command callbacks used by these steps.
# noinspection PyProtectedMember
class ProfileSteps(HybridJourney):
    """Keep extra profiles and drafts separate from the original contact."""

    finish_command  : Callable[[], None]
    selected_peer   : Callable[[], bool]
    authenticate_history_action: Callable[[], None]
    expected_method : str
    expected_enabled: bool

    def __init__(self,
                 side     : User,
                 shared   : Path,
                 deadline : float
                 ) -> None:
        super().__init__(side, shared, deadline)
        self.main_profile_id      = ''
        self.private_profile_id   = ''
        self.work_profile_id      = ''
        self.work_profile_address = ''
        self.initial_own_address  = ''
        self.initial_peer_address = ''
        self.dedicated_mode       = False

    def profile(self, name: str) -> ProfileDisplay:
        """Find one profile by its displayed name."""
        tx = self.window.transmitter._conversation_page
        matches: list[ProfileDisplay] = [profile for profile in tx.backend.list_profiles() if profile.name == name]
        if len(matches) != 1:
            raise AssertionError(f'Expected one profile named {name}, found {len(matches)}')
        return matches[0]

    def profile_visible_everywhere(self, name: str) -> bool:
        """Read the profile rows in Transmitter, Receiver, and Relay."""
        tx       = self.window.transmitter._conversation_page
        profiles = [profile for profile in tx.backend.list_profiles() if profile.name == name]
        if len(profiles) != 1:
            return False

        profile = profiles[0]
        tx_rows = [tx._profiles.item(row).data(Qt.ItemDataRole.UserRole)
                   for row in range(tx._profiles.count())]
        tx_names = [tx._profiles.item(row).data(Qt.ItemDataRole.AccessibleTextRole)
                    for row in range(tx._profiles.count())
                    if tx._profiles.item(row).data(Qt.ItemDataRole.UserRole) == profile.profile_pub_key]

        rx = self.window.receiver._conversation_page

        rx_rows = [rx._profiles.item(row).data(Qt.ItemDataRole.UserRole)
                   for row in range(rx._profiles.count())]
        rx_names = [rx._profiles.item(row).data(Qt.ItemDataRole.AccessibleTextRole)
                    for row in range(rx._profiles.count())
                    if rx._profiles.item(row).data(Qt.ItemDataRole.UserRole) == profile.profile_pub_key]

        relay = self.window.relay
        return (profile.profile_pub_key in tx_rows and profile.profile_pub_key in rx_rows
                and len(tx_names) == 1 and str(tx_names[0]).startswith(f'{name},')
                and len(rx_names) == 1 and str(rx_names[0]).startswith(f'{name},')
                and relay._profile_tabs.profile_index(profile.onion_address) >= 0
                and any(item.address == profile.onion_address for item in relay._backend.profiles))

    def check_profile_contacts(
            self,
            profile : str,
            peers   : list[str],
            ) -> None:
        """Check the selected profile's stored contacts and visible rows on both endpoints."""
        if profile == 'main':
            profile_id = self.main_profile_id
            record     = 'address'
        elif profile == 'work':
            profile_id = self.work_profile_id
            record     = 'address'
        elif profile == 'private':
            profile_id = self.private_profile_id
            record     = 'dedicated_address'
        else:
            raise AssertionError('Contact isolation requires the Main, Work, or Private profile')
        expected: set[str] = set()
        for side in peers:
            address = read_record(self.file(side, record))
            if address is None:
                raise AssertionError(f'Missing {side} address for the {profile} contact check')
            expected.add(address['address'])

        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        profiles : list[ProfileDisplay]      = tx.backend.list_profiles()
        contacts : list[ContactDisplay]      = tx.backend.list_contacts()
        receiver : list[ConversationDisplay] = rx._backend.list_conversations()

        cached = rx._conversation_state.conversations_by_uid

        tx_rows = {str(tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole))
                   for row in range(tx.contacts_widget.count())}
        rx_rows = {str(rx._conversations.item(row).data(Qt.ItemDataRole.UserRole))
                   for row in range(rx._conversations.count())}
        if ([item.profile_pub_key for item in profiles if item.active] != [profile_id]
                or self.receiver_profile_id() != profile_id):
            raise AssertionError('Contact isolation checked the wrong active profile')
        if ({contact.address for contact in contacts} != expected
                or set(tx.contacts_by_address) != expected or tx_rows != expected):
            raise AssertionError('Transmitter mixed contact identities across profiles')
        if ({row.identifier for row in receiver} != expected
                or any(row.kind != 'contact' or row.profile_pub_key != profile_id for row in receiver)):
            raise AssertionError('Receiver returned contacts owned by another profile')
        if (set(cached) != rx_rows or rx_rows != {row.uid for row in receiver}
                or {row.identifier for row in cached.values()} != expected
                or any(row.profile_pub_key != profile_id for row in cached.values())):
            raise AssertionError('Receiver mixed visible rows or cached contact identities across profiles')
        self.finish_command()

    def open_add_menu(self) -> AddContactProfileOrGroupMenu:
        """Open the add menu and return its widget."""
        window: LocalTestMainWindow = self.window
        tx = window.transmitter._conversation_page
        QTest.mouseClick(tx.add_menu_button, Qt.MouseButton.LeftButton)
        menu = tx._add_menu
        if not isinstance(menu, AddContactProfileOrGroupMenu):
            raise AssertionError('Add menu did not open')
        return menu

    def open_create_profile(self) -> CreateProfilePopover:
        """Choose Create Profile from the add menu and answer its password prompt."""
        window: LocalTestMainWindow = self.window

        tx      = window.transmitter._conversation_page
        backend = tx.backend
        if backend is None:
            raise AssertionError('Creating a profile requires an unlocked Transmitter')

        def choose_create_profile() -> None:
            """Choose Create Profile from the add menu."""
            menu = self.open_add_menu()
            QTest.mouseClick(menu.create_profile_button, Qt.MouseButton.LeftButton)

        if self.expected_method == 'check_password_policy':
            profiles = backend.list_profiles()

            def creation_is_pending() -> bool:
                """Keep the same profiles and selection before the naming form opens."""
                return tx._create_profile_popover is None and backend.list_profiles() == profiles

            check_action_password(tx, choose_create_profile, creation_is_pending, self.authenticate_history_action,
                                  self.expected_enabled is True, 'Create a new profile.')
        else:
            choose_create_profile()
            if backend.settings.auth_create_profile:
                self.authenticate_history_action()

        popover = tx._create_profile_popover
        if popover is None or not popover.isVisible():
            raise AssertionError('Create Profile did not open')
        return popover

    def create_extra_profile(self) -> None:
        """Create Work from + and reject its duplicate name."""
        tx = self.window.transmitter._conversation_page
        self.main_profile_id = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)
        before  = len(tx.backend.list_profiles())
        popover = self.open_create_profile()
        if not popover.isVisible():
            raise AssertionError('Create Profile did not open')
        if self.expected_method == 'oversized-pastes':
            QTest.keyClicks(popover.name_input, 'Draft')
            popover.name_input.selectAll()
            paste_text(popover.name_input, 'P' * (MAX_PROFILE_NAME_CHARS + 1))
            QTest.mouseClick(popover.ok_button, Qt.MouseButton.LeftButton)
            if (not popover.isVisible() or popover.name_input.text() != 'Draft'
                    or not popover.error_label.isVisible() or popover.ok_button.isEnabled()
                    or len(tx.backend.list_profiles()) != before):
                raise AssertionError('An oversized name replaced the draft or created a profile')
            popover.name_input.selectAll()
        QTest.keyClicks(popover.name_input, 'Work')
        QTest.mouseClick(popover.ok_button, Qt.MouseButton.LeftButton)
        if len(tx.backend.list_profiles()) != before + 1:
            raise AssertionError('Work was not created')
        self.work_profile_id = self.profile('Work').profile_pub_key
        self.work_profile_address = self.profile('Work').onion_address
        self.wait('Work profile in Transmitter, Receiver, and Relay',
                  lambda: self.profile_visible_everywhere('Work'),
                  self.check_duplicate_profile)

    def check_duplicate_profile(self) -> None:
        """Show the duplicate-name warning without adding another profile."""
        tx = self.window.transmitter._conversation_page
        menu = self.open_add_menu()
        QTest.mouseClick(menu.create_profile_button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_create_profile:
            self.authenticate_history_action()
        popover = tx._create_profile_popover
        if popover is None:
            raise AssertionError('Create Profile did not reopen')
        QTest.keyClicks(popover.name_input, 'work')
        QTest.mouseClick(popover.ok_button, Qt.MouseButton.LeftButton)
        if not popover.error_label.isVisible() or len(tx.backend.list_profiles()) != 2:
            raise AssertionError('Duplicate profile name was accepted without a warning')
        QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
        self.wait('Work Onion Service address in Relay',
                  lambda: self.window.relay._profile_tabs.profile_index(
                      self.profile('Work').onion_address) >= 0,
                  self.copy_extra_profile_address)

    def copy_extra_profile_address(self) -> None:
        """Use Relay's profile tab and Copy control to share its account."""
        relay   = self.window.relay
        address = self.profile('Work').onion_address
        tabs    = relay._profile_tabs
        index   = tabs.profile_index(address)
        QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(index).center())
        self.wait('Work address selected in Relay',
                  lambda: relay._address_panel._address_value == address,
                  self.check_copied_profile_address)

    def check_copied_profile_address(self) -> None:
        """Check Relay copied the selected profile account."""
        relay   = self.window.relay
        address = self.profile('Work').onion_address
        QTest.mouseClick(relay._address_panel._copy_button, Qt.MouseButton.LeftButton)
        if QApplication.clipboard().text() != address:
            raise AssertionError('Relay did not copy the Work address')
        self.finish_command()

    def profile_row(self, profile_id: str) -> int:
        """Find a profile's row in the Transmitter list."""
        tx   = self.window.transmitter._conversation_page
        rows = [row for row in range(tx._profiles.count())
                if tx._profiles.item(row).data(Qt.ItemDataRole.UserRole) == profile_id]
        if len(rows) != 1:
            raise AssertionError('Profile row was missing')
        return rows[0]

    def click_profile(self, profile_id: str) -> None:
        """Select a Source profile through its visible list row."""
        tx       = self.window.transmitter._conversation_page
        profiles = tx._profiles
        item     = profiles.item(self.profile_row(profile_id))
        QTest.mouseClick(profiles.viewport(), Qt.MouseButton.LeftButton,
                         pos=profiles.visualItemRect(item).center())

    def click_profile_to_sync_receiver(self, profile_id: str) -> None:
        """Trigger a Source profile change when Receiver restored a different profile."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if any(profile.active and profile.profile_pub_key == profile_id for profile in tx.backend.list_profiles()):
            # Clicking Source's current row sends no selection command.
            receiver_profile = next(profile for profile in rx._backend.list_profiles() if profile.active)
            if receiver_profile.profile_pub_key != profile_id:
                self.click_profile(receiver_profile.profile_pub_key)
        self.click_profile(profile_id)

    def open_profile_menu(self, profile_id: str) -> QMenu:
        """Open a profile row's context menu with a right click."""
        tx       = self.window.transmitter._conversation_page
        profiles = tx._profiles
        item     = profiles.item(self.profile_row(profile_id))
        point    = profiles.visualItemRect(item).center()

        self.window.raise_()
        self.window.activateWindow()

        QApplication.processEvents()
        QTest.mouseClick(profiles.viewport(), Qt.MouseButton.LeftButton, pos=point)
        QApplication.sendEvent(profiles.viewport(),
                               QContextMenuEvent(QContextMenuEvent.Reason.Mouse,
                                                 point, profiles.viewport().mapToGlobal(point)))
        QApplication.processEvents()
        menus = [menu for menu in tx.findChildren(QMenu) if menu.isVisible()
                 and any(action.text() == 'Profile Settings' for action in menu.actions())]
        if len(menus) != 1:
            raise AssertionError('Profile context menu did not open')
        return menus[0]

    def rename_and_select_profile(self) -> None:
        """Rename Work, then switch between it and the main contact profile."""
        tx = self.window.transmitter._conversation_page

        def enter_profile_name() -> ProfileSettingsDialog:
            """Open Profile Settings for Work and enter its new name."""
            menu   = self.open_profile_menu(self.work_profile_id)
            action = next(action for action in menu.actions() if action.text() == 'Profile Settings')
            QTest.mouseClick(menu, Qt.MouseButton.LeftButton,
                             pos=menu.actionGeometry(action).center())

            editor: O[ProfileSettingsDialog] = tx._profile_settings_dialog
            if editor is None or not editor.isVisible():
                raise AssertionError('Profile Settings did not open')
            editor.profile_name.selectAll()
            QTest.keyClicks(editor.profile_name, 'Projects')
            return editor

        dialog = enter_profile_name()

        def save_profile_name() -> None:
            """Save the name through Profile Settings, reopening it after a rejected save."""
            nonlocal dialog
            if not dialog.isVisible():
                dialog = enter_profile_name()
            buttons = dialog.findChild(QDialogButtonBox)
            if buttons is None:
                raise AssertionError('Profile Settings did not show its buttons')
            save = buttons.button(QDialogButtonBox.StandardButton.Save)
            QTest.mouseClick(save, Qt.MouseButton.LeftButton)

        if self.expected_method == 'check_password_policy':
            work = self.profile('Work')

            def rename_is_pending() -> bool:
                """Check the captured name and ensure the Work profile is still unchanged."""
                return dialog.profile_name.text() == 'Projects' and self.profile('Work') == work

            check_action_password(tx, save_profile_name, rename_is_pending, self.authenticate_history_action,
                                  self.expected_enabled is True, 'Save changes to profile settings for Work.')
        else:
            save_profile_name()
            if tx.backend.settings.auth_profile_settings:
                self.authenticate_history_action()

        if (self.profile('Projects').profile_pub_key != self.work_profile_id
                or self.profile('Projects').onion_address != self.work_profile_address):
            raise AssertionError('Renaming changed the profile identity or address')

        self.wait('renamed profile in Receiver',
                  lambda: self.profile_visible_everywhere('Projects'),
                  self.select_both_profiles)

    def select_both_profiles(self) -> None:
        """Check the empty profile hides the main contact."""
        tx = self.window.transmitter._conversation_page
        self.click_profile(self.work_profile_id)
        if tx.contacts_widget.count() != 0 or tx.selected_address == self.peer_address:
            raise AssertionError('The empty Projects profile showed the main contact')
        self.wait('Receiver selected Projects',
                  lambda: self.receiver_profile_id() == self.work_profile_id
                  and self.window.receiver._conversation_page._conversation_state.active_uid is None,
                  self.select_main_profile)

    def select_main_profile(self) -> None:
        """Restore the main profile on both endpoints."""
        tx = self.window.transmitter._conversation_page
        self.click_profile(self.main_profile_id)
        if self.peer_address not in tx.contacts_by_address:
            raise AssertionError('Main contact did not return after profile selection')
        self.wait('Receiver selected the main profile',
                  lambda: self.receiver_profile_id() == self.main_profile_id,
                  self.finish_command)

    def receiver_profile_id(self) -> str:
        """Read the Receiver's selected profile ID."""
        rx   = self.window.receiver._conversation_page
        item = rx._profiles.currentItem()
        return str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else ''

    def open_contact_setup(self, continuation: O[Callable[[], None]] = None) -> None:
        """Open contact creation and require a profile choice before account entry."""
        tx   = self.window.transmitter._conversation_page
        menu = self.open_add_menu()
        QTest.mouseClick(menu.add_contact_button, Qt.MouseButton.LeftButton)
        if tx.backend.settings.auth_start_key_exchange:
            self.wait('contact setup authentication',
                      lambda: tx._action_authentication_popover is not None,
                      lambda: self.authenticate_contact_setup(continuation or self.check_contact_profile_choice))
            return
        self.wait('contact profile choice before address entry',
                  lambda: tx._profile_selection_dialog is not None,
                  continuation or self.check_contact_profile_choice)

    def authenticate_contact_setup(self, continuation: Callable[[], None]) -> None:
        """Authenticate contact creation before continuing with the profile choice."""
        tx   = self.window.transmitter._conversation_page
        auth = tx._action_authentication_popover
        QTest.keyClicks(auth.password_input, f'test-only-hybrid-{self.side}-password')
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        self.wait('contact profile choice before address entry',
                  lambda: tx._profile_selection_dialog is not None, continuation)

    def check_contact_profile_choice(self) -> None:
        """Choose Projects before entering the contact account."""
        tx = self.window.transmitter._conversation_page
        if tx._add_contact_dialog is not None:
            raise AssertionError('Address form opened before profile choice')

        selection = tx._profile_selection_dialog
        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        index = selection.profile_combo.findData(self.work_profile_id)

        if index < 0:
            raise AssertionError('Projects was not an existing-profile option')

        selection.profile_combo.setCurrentIndex(index)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        form = tx.active_add_contact_dialog

        if form is None:
            raise AssertionError('Address form did not open after profile choice')
        if not self.profile('Projects').active:
            raise AssertionError('Draft was not attached to the chosen profile')
        self.finish_command()

    @staticmethod
    def paste_address(form: AddContactDialog, address: str) -> None:
        """Paste an out-of-band account into the visible chunk input."""
        # Concurrent workers share the native desktop clipboard. Keep this
        # fixture local while exercising the real Ctrl+V handler and validation.
        with patch.object(QGuiApplication, 'clipboard') as clipboard:
            clipboard.return_value.text.return_value = address
            QTest.keyClick(form._address._fields[0], Qt.Key.Key_V,
                           Qt.KeyboardModifier.ControlModifier)

    def current_contact_form(self) -> AddContactDialog:
        """Return the open contact form after an in-app page change."""
        form = self.window.transmitter._conversation_page._add_contact_dialog
        if form is None:
            raise AssertionError('Contact address form did not open')
        return form

    def check_existing_profile_draft(self) -> None:
        """Check invalid input, Back, help, profile switching, and draft resume."""
        tx = self.window.transmitter._conversation_page
        form = tx._add_contact_dialog

        if form is None or not self.profile('Projects').active:
            raise AssertionError('Projects draft form is missing')

        self.paste_address(form, 'x' * 56)
        if form.can_submit or not form._address_status.isVisible():
            raise AssertionError('Invalid address was not rejected')

        form._address.clear()
        self.paste_address(form, self.peer_address)
        QTest.keyClicks(form._nick, 'Draft Bob')
        if form.address != self.peer_address or form.entered_nick != 'Draft Bob':
            raise AssertionError('Address draft did not retain the entered values')

        QTest.mouseClick(tx.conversation_pane.add_contact_help_button,
                         Qt.MouseButton.LeftButton)
        self.wait('address help article opens',
                  lambda: tx._help_popover is not None and tx._help_popover.isVisible(),
                  self.close_draft_help)

    def close_draft_help(self) -> None:
        """Close the article and return to the unchanged account draft."""
        tx           = self.window.transmitter._conversation_page
        help_popover = tx._help_popover

        if help_popover is None or help_popover.current_page != TRANSMITTER_HELP_NEW_ACCOUNT_PAGE:
            raise AssertionError('New address help article was not open')

        buttons = [button for button in help_popover.findChildren(QPushButton)
                   if button.text() == 'Close']

        if len(buttons) != 1:
            raise AssertionError('Help Close button was missing')

        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        form = tx._add_contact_dialog
        if form is None or form.address != self.peer_address or form.entered_nick != 'Draft Bob':
            raise AssertionError('Help lost the unfinished address form')

        QTest.mouseClick(tx.conversation_pane.add_contact_cancel_button,
                         Qt.MouseButton.LeftButton)
        selection = tx._profile_selection_dialog
        if tx._add_contact_dialog is not None or selection is None:
            raise AssertionError('Go Back did not restore profile selection')

        if selection.profile_combo.currentData() != self.work_profile_id:
            raise AssertionError('Go Back lost the selected profile')

        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        form = self.current_contact_form()

        if form.address != self.peer_address or form.entered_nick != 'Draft Bob':
            raise AssertionError('Go Back did not restore address and nick')

        self.click_profile(self.main_profile_id)
        if tx.active_add_contact_dialog is None or tx.add_contact_placeholder_in_active_profile():
            raise AssertionError('Changing profiles discarded or misplaced the draft')

        self.wait('Receiver changed to main profile with draft retained',
                  lambda: self.receiver_profile_id() == self.main_profile_id,
                  self.resume_extra_profile_draft)

    def resume_extra_profile_draft(self) -> None:
        """Return to Projects and select its saved New account row."""
        self.click_profile(self.work_profile_id)
        self.wait('Receiver changed back to Projects',
                  lambda: self.receiver_profile_id() == self.work_profile_id,
                  self.select_saved_draft)

    def select_saved_draft(self) -> None:
        """Resume and then cancel the saved contact draft."""
        tx   = self.window.transmitter._conversation_page
        rows = [row for row in range(tx.contacts_widget.count())
                if tx.is_add_contact_placeholder_address(str(
                    tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole)))]

        if len(rows) != 1:
            raise AssertionError('New address draft row was missing from Projects')

        item = tx.contacts_widget.item(rows[0])
        QTest.mouseClick(tx.contacts_widget.viewport(), Qt.MouseButton.LeftButton,
                         pos=tx.contacts_widget.visualItemRect(item).center())

        form = tx._add_contact_dialog
        if form is None or form.address != self.peer_address or form.entered_nick != 'Draft Bob':
            raise AssertionError('Selecting New address did not restore the draft')

        QTest.mouseClick(tx.conversation_pane.add_contact_cancel_button, Qt.MouseButton.LeftButton)
        QTest.mouseClick(tx.conversation_pane.add_contact_cancel_button, Qt.MouseButton.LeftButton)

        if tx._add_contact_dialog is not None or tx._profile_selection_dialog is not None:
            raise AssertionError('Cancel did not discard the contact operation')
        if self.peer_address in tx.contacts_by_address:
            raise AssertionError('Cancelling the draft created a contact')

        self.finish_command()

    def check_duplicate_contact(self) -> None:
        """Reject an account already installed on the selected main profile."""
        self.click_profile(self.main_profile_id)
        self.wait('Receiver selected main profile before duplicate address check',
                  lambda: self.receiver_profile_id() == self.main_profile_id
                  and any(contact.kind == 'contact' and contact.identifier == self.peer_address
                          for contact in self.window.receiver._conversation_page
                          ._conversation_state.conversations_by_uid.values()),
                  lambda: self.open_contact_setup(self.check_duplicate_contact_choice))

    def check_duplicate_contact_choice(self) -> None:
        """Reject the existing peer account in the new-contact form."""
        tx        = self.window.transmitter._conversation_page
        selection = tx._profile_selection_dialog

        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)

        index = selection.profile_combo.findData(self.main_profile_id)
        selection.profile_combo.setCurrentIndex(index)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)

        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('Duplicate contact form did not open')

        QTest.keyClicks(form._nick, 'Duplicate Bob')
        self.paste_address(form, self.peer_address)

        if (form.can_submit or not form._address_status.isVisible()
                or 'already a contact' not in form._address_status.text()):
            raise AssertionError('Duplicate contact was not rejected by the address form')

        if tx.conversation_pane.add_contact_ok_button.isEnabled():
            raise AssertionError('Duplicate contact left the submit button enabled')

        if len([contact for contact in tx.contacts_by_address.values()
                if contact.address == self.peer_address]) != 1:
            raise AssertionError('Duplicate contact changed the installed address')

        state = self.window.receiver._conversation_page._conversation_state
        if len([contact for contact in state.conversations_by_uid.values()
                if contact.kind == 'contact' and contact.identifier == self.peer_address]) != 1:
            raise AssertionError('Duplicate contact changed Receiver conversations')

        QTest.mouseClick(tx.conversation_pane.add_contact_cancel_button, Qt.MouseButton.LeftButton)
        QTest.mouseClick(tx.conversation_pane.add_contact_cancel_button, Qt.MouseButton.LeftButton)
        self.finish_command()

    def create_profile_from_contact(self) -> None:
        """Create Private as part of contact setup before entering an account."""
        self.click_profile(self.main_profile_id)
        self.open_contact_setup(self.choose_new_contact_profile)

    def choose_new_contact_profile(self) -> None:
        """Choose a new Private profile for the contact draft."""
        tx        = self.window.transmitter._conversation_page
        selection = tx._profile_selection_dialog

        QTest.mouseClick(selection.new_radio, Qt.MouseButton.LeftButton)
        if self.expected_method == 'oversized-pastes':
            profiles = tx.backend.list_profiles()
            QTest.keyClicks(selection.name_input, 'Draft')
            selection.name_input.selectAll()
            paste_text(selection.name_input, 'P' * (MAX_PROFILE_NAME_CHARS + 1))
            QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
            if (tx._profile_selection_dialog is not selection or tx._add_contact_dialog is not None
                    or selection.name_input.text() != 'Draft' or not selection.name_warning.isVisible()
                    or tx.backend.list_profiles() != profiles):
                raise AssertionError('An oversized profile name changed the draft or advanced Add Contact')
            selection.name_input.selectAll()
        QTest.keyClicks(selection.name_input, 'Private')
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)

        if tx._add_contact_dialog is None or not self.profile('Private').active:
            raise AssertionError('New profile did not precede the address form')

        self.private_profile_id = self.profile('Private').profile_pub_key
        self.wait('Private profile in all three programs',
                  lambda: self.profile_visible_everywhere('Private'),
                  self.publish_dedicated_address)

    def create_bob_profile(self) -> None:
        """Give Bob a second real account for the dedicated-profile contact."""
        tx = self.window.transmitter._conversation_page
        self.main_profile_id = next(profile.profile_pub_key for profile in tx.backend.list_profiles() if profile.active)

        popover = self.open_create_profile()
        QTest.keyClicks(popover.name_input, 'Private Bob')
        QTest.mouseClick(popover.ok_button, Qt.MouseButton.LeftButton)

        self.private_profile_id = self.profile('Private Bob').profile_pub_key

        self.wait('Bob second profile in all three programs',
                  lambda: self.profile_visible_everywhere('Private Bob'),
                  self.publish_dedicated_address)

    def publish_dedicated_address(self) -> None:
        """Hand the new account to the other user as out-of-band data."""
        name = 'Private' if self.side == User.Alice else 'Private Bob'
        profile = self.profile(name)
        publish(self.file(self.side, 'dedicated_address'),
                {'address': profile.onion_address, 'profile_id': profile.profile_pub_key})
        self.finish_command()

    def start_dedicated_contact(self) -> None:
        """Begin a second real hybrid exchange between the new accounts."""
        ours   = read_record(self.file(self.side,  'dedicated_address'))
        theirs = read_record(self.file(self.other, 'dedicated_address'))
        if ours is None or theirs is None:
            raise AssertionError('Both dedicated addresses must exist before key exchange')

        self.initial_own_address  = self.own_address
        self.initial_peer_address = self.peer_address

        self.own_address    = ours['address']
        self.peer_address   = theirs['address']
        self.dedicated_mode = True

        own_key = OnionPublicKeyContact.from_onion_address(self.own_address)
        peer_key = OnionPublicKeyContact.from_onion_address(self.peer_address)

        self.responder = not user_uses_ml_kem_public_key(
            own_key.public_bytes_raw, peer_key.public_bytes_raw)

        if self.responder:
            self.wait('dedicated contact request delivered',
                      self.contact_request_received, self.enter_dedicated_contact)
        else:
            self.enter_dedicated_contact()

    def enter_dedicated_contact(self) -> None:
        """Use Alice's open new-profile form or Bob's existing-profile choice."""
        tx = self.window.transmitter._conversation_page
        if tx._add_contact_dialog is not None:
            self.fill_dedicated_contact_form()
        else:
            self.open_contact_setup(self.choose_bob_dedicated_profile)

    def choose_bob_dedicated_profile(self) -> None:
        """Choose Bob's Private profile for the second contact."""
        tx        = self.window.transmitter._conversation_page
        selection = tx._profile_selection_dialog
        selection.existing_radio.setFocus()
        QTest.keyClick(selection.existing_radio, Qt.Key.Key_Space)
        index = selection.profile_combo.findData(self.private_profile_id)
        if not selection.existing_radio.isChecked() or index < 0:
            raise AssertionError("The profile chooser did not select Bob's Private profile")

        selection.profile_combo.setCurrentIndex(index)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.fill_dedicated_contact_form()

    def fill_dedicated_contact_form(self) -> None:
        """Submit the other user's second account from the selected profile."""
        tx   = self.window.transmitter._conversation_page
        form = tx._add_contact_dialog

        if form is None or not any(profile.active and profile.profile_pub_key == self.private_profile_id
                                   for profile in tx.backend.list_profiles()):
            raise AssertionError('Dedicated profile did not own the contact form')

        if self.expected_method == 'oversized-pastes':
            self.reject_oversized_address_edits(form)
        self.paste_address(form, self.peer_address)
        if self.expected_method == 'oversized-pastes':
            self.reject_oversized_new_contact_nick(form)
        QTest.keyClicks(form._nick, 'Private Bob' if self.side == User.Alice else 'Private Alice')
        if not form.can_submit:
            raise AssertionError(f'Dedicated peer address was rejected: {form._address_status.text()}')

        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        self.wait('dedicated hybrid key-exchange screen',
                  lambda: tx.active_key_exchange_dialog is not None,
                  self.exchange_keys)

    def reject_oversized_address_edits(self, form: AddContactDialog) -> None:
        """Keep an incomplete account while rejecting a full paste and a later chunk with extra characters."""
        ok        = self.window.transmitter._conversation_page.conversation_pane.add_contact_ok_button
        first     = self.peer_address[:ACCOUNT_CHUNK_SIZE]
        next_part = self.peer_address[ACCOUNT_CHUNK_SIZE:2 * ACCOUNT_CHUNK_SIZE]
        fields    = form._address._fields
        QTest.keyClicks(fields[0], first)
        QTest.keyClicks(fields[1], next_part[:-1])
        draft = first + next_part[:-1]

        self.paste_address(form, self.peer_address + 'a')
        if form.address != draft or ok.isEnabled() or not form._address_status.isVisible():
            raise AssertionError('An oversized TFC address replaced the draft or enabled OK')
        fields[1].selectAll()
        commit_input_method_text(fields[1], next_part + 'a')
        if form.address != draft or ok.isEnabled() or not form._address_status.isVisible():
            raise AssertionError('An oversized TFC address chunk replaced the draft or enabled OK')

    def reject_oversized_new_contact_nick(self, form: AddContactDialog) -> None:
        """Keep the nickname draft and block Add Contact despite a valid account."""
        tx = self.window.transmitter._conversation_page
        ok = tx.conversation_pane.add_contact_ok_button
        QTest.keyClicks(form._nick, 'Draft')
        form._nick.selectAll()
        paste_text(form._nick, 'N' * (NICK_MAX_LENGTH + 1))
        QTest.mouseClick(ok, Qt.MouseButton.LeftButton)
        if (form.entered_nick != 'Draft' or form.address != self.peer_address or ok.isEnabled()
                or not form._address_status.isVisible() or tx.active_add_contact_dialog is not form
                or self.peer_address in tx.contacts_by_address):
            raise AssertionError('An oversized nickname changed the draft or created a contact')
        form._nick.selectAll()

    def input_relay_key(self) -> None:
        """Show the profile that owns the received key before copying it."""
        if self.dedicated_mode:
            relay = self.window.relay
            tabs  = relay._profile_tabs
            index = tabs.profile_index(self.own_address)
            if index < 0:
                raise AssertionError('Dedicated profile was missing from Relay tabs')

            QTest.mouseClick(tabs, Qt.MouseButton.LeftButton, pos=tabs.tabRect(index).center())
            if relay._backend.active_profile_address != self.own_address:
                raise AssertionError('Relay did not select the dedicated profile')

        super().input_relay_key()

    def publish_fingerprints(self) -> None:
        """Keep the new contact's fingerprints separate from the original pair."""
        if not self.dedicated_mode:
            super().publish_fingerprints()
            return

        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.verification_button, Qt.MouseButton.LeftButton)
        popover = tx._key_verification_popover

        if popover is None or popover._user_fingerprint is None or popover._contact_fingerprint is None:
            raise AssertionError('Dedicated fingerprints did not appear')

        publish(self.file(self.side, 'dedicated_fingerprint'), {
            'address': self.own_address, 'peer': self.peer_address,
            'tx': popover._user_fingerprint.text(),
            'rx': popover._contact_fingerprint.text()})

        QTest.mouseClick(popover._close_button, Qt.MouseButton.LeftButton)
        self.wait('peer dedicated fingerprint available out of band',
                  lambda: read_record(self.file(self.other, 'dedicated_fingerprint')) is not None,
                  self.compare_dedicated_fingerprints)

    def dedicated_confirmation(self) -> str:
        """Read the second contact's confirmation code from Receiver."""
        state = self.window.receiver._conversation_page._conversation_state
        for uid, message in state.confirmation_code_by_uid.items():
            contact = state.conversations_by_uid.get(uid)
            if (contact is not None and contact.identifier == self.peer_address
                    and 'Confirmation code (to Transmitter):' in message.content):
                return message.content.rsplit(':', 1)[1].strip()
        return ''

    def receiver_confirmation_ready(self) -> bool:
        """Wait for the confirmation code for the active contact."""
        if self.dedicated_mode:
            return bool(self.dedicated_confirmation())
        return super().receiver_confirmation_ready()

    def finish_contact(self) -> None:
        """Complete confirmation for the second contact when selected."""
        if not self.dedicated_mode:
            super().finish_contact()
            return

        tx = self.window.transmitter._conversation_page
        dialog = tx.active_key_exchange_dialog
        if dialog is None:
            raise AssertionError('Dedicated key-exchange dialog closed early')

        QTest.keyClicks(dialog._receiver_confirmation_code, self.dedicated_confirmation())
        if not dialog._closing_after_confirm:
            raise AssertionError(f'Dedicated confirmation failed: {dialog._receiver_status.text()}')
        self.wait('dedicated fingerprint verification control',
                  self.fingerprints_ready, self.publish_fingerprints)

    def compare_dedicated_fingerprints(self) -> None:
        """Match both directions of the second contact's fingerprints."""
        ours  = read_record(self.file(self.side, 'dedicated_fingerprint'))
        theirs = read_record(self.file(self.other, 'dedicated_fingerprint'))

        if ours is None or theirs is None:
            raise AssertionError('Both dedicated fingerprints must be available')
        if (ours['peer'] != theirs['address'] or theirs['peer'] != ours['address']
                or ours['tx'] != theirs['rx'] or ours['rx'] != theirs['tx']):
            raise AssertionError('Dedicated key fingerprints did not match')
        self.wait('dedicated message composer ready',
                  self.message_composer_ready, self.send_greeting)

    def message_composer_ready(self) -> bool:
        """Wait for the dedicated Relay route before its first greeting."""
        return super().message_composer_ready() and (not self.dedicated_mode
                                                     or self.peer_online(self.peer_address))

    def publish_dedicated_completion(self) -> None:
        """Check profile ownership and both real Receiver greeting copies."""
        tx       = self.window.transmitter._conversation_page
        contacts = tx.backend.list_contacts()

        if len(contacts) != 1 or contacts[0].address != self.peer_address:
            raise AssertionError('Dedicated profile does not own the new contact')

        state   = self.window.receiver._conversation_page._conversation_state
        matches = [contact for contact in state.conversations_by_uid.values()
                   if contact.kind == 'contact' and contact.identifier == self.peer_address
                   and contact.profile_pub_key == self.private_profile_id]

        if len(matches) != 1:
            raise AssertionError('Receiver did not attach the contact to the dedicated profile')
        if not self.profile_visible_everywhere('Private' if self.side == User.Alice else 'Private Bob'):
            raise AssertionError('Dedicated Onion Service was missing from Relay')

        publish(self.file(self.side, 'dedicated_complete'), {'address': self.own_address})
        self.wait('both dedicated Receivers show greetings',
                  lambda: all(self.file(side, 'dedicated_complete').exists()
                              for side in (User.Alice, User.Bob)),
                  self.restore_main_contact)

    def restore_main_contact(self) -> None:
        """Return to the original Alice/Bob conversation for later tasks."""
        tx = self.window.transmitter._conversation_page
        self.click_profile(self.main_profile_id)

        rows = [row for row in range(tx.contacts_widget.count())
                if str(tx.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole))
                == self.initial_peer_address]

        if len(rows) != 1:
            raise AssertionError('Original contact was not visible after profile switch')

        item = tx.contacts_widget.item(rows[0])
        QTest.mouseClick(tx.contacts_widget.viewport(), Qt.MouseButton.LeftButton,
                         pos=tx.contacts_widget.visualItemRect(item).center())

        self.own_address    = self.initial_own_address
        self.peer_address   = self.initial_peer_address
        self.dedicated_mode = False

        self.wait('original contact restored on both endpoints',
                  self.selected_peer, self.finish_command)

    def delete_extra_profile(self) -> None:
        """Cancel, then confirm deletion of the empty Projects profile."""
        tx = self.window.transmitter._conversation_page
        self.click_profile(self.main_profile_id)

        menu = self.open_profile_menu(self.work_profile_id)
        buttons = [button for button in menu.findChildren(QPushButton)
                   if button.text() == 'Delete Profile']
        if len(buttons) != 1:
            raise AssertionError('Delete Profile menu action was missing')

        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        popover = tx._delete_profile_popover
        if popover is None or popover.delete_button is None:
            raise AssertionError('Empty profile deletion was not offered')

        QTest.mouseClick(popover.cancel_button, Qt.MouseButton.LeftButton)
        if self.profile('Projects').profile_pub_key != self.work_profile_id:
            raise AssertionError('Cancelled profile deletion removed Projects')

        menu    = self.open_profile_menu(self.work_profile_id)
        buttons = [button for button in menu.findChildren(QPushButton)
                   if button.text() == 'Delete Profile']

        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        popover = tx._delete_profile_popover
        if self.expected_method == 'check_password_policy':
            projects = self.profile('Projects')
            delete   = popover.delete_button

            def deletion_is_pending() -> bool:
                """Keep the same profile and deletion prompt until approval."""
                return (tx._delete_profile_popover is popover and popover.isVisible()
                        and self.profile('Projects') == projects)

            check_action_password(tx, lambda: QTest.mouseClick(delete, Qt.MouseButton.LeftButton),
                                  deletion_is_pending, self.authenticate_history_action,
                                  self.expected_enabled is True,
                                  'Permanently delete this profile and its pending exchanges.')
        else:
            QTest.mouseClick(popover.delete_button, Qt.MouseButton.LeftButton)
            if tx.backend.settings.auth_delete_profile:
                self.authenticate_history_action()
        self.wait('Projects removed from all three programs',
                  self.extra_profile_removed, self.finish_command)

    def extra_profile_removed(self) -> bool:
        """Check Projects disappeared from all three programs."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page

        relay  = self.window.relay
        tx_ids = [profile.profile_pub_key for profile in tx.backend.list_profiles()]
        rx_ids = [rx._profiles.item(row).data(Qt.ItemDataRole.UserRole)
                  for row in range(rx._profiles.count())]

        relay_addresses = [profile.address for profile in relay._backend.profiles]
        return (self.work_profile_id not in tx_ids and self.work_profile_id not in rx_ids
                and self.work_profile_address not in relay_addresses
                and relay._profile_tabs.profile_index(self.work_profile_address) < 0)
