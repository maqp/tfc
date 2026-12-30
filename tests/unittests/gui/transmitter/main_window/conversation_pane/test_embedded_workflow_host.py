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

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_profiles import ProfileDisplay
from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, KexMethod, PublicKeyEncoding
from src.common.utils.encoding import encode_bound_public_key
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog
from src.gui.transmitter.contact_management.contact_creation.select_profile_dialog import ContactProfileChoice, SelectProfileDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.contact_management.key_exchange.public_key_exchange.public_key_exchange_flow import MLKEM1024X448KeyExchangeDialog
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog
from src.gui.transmitter.main_window.conversation_pane.embedded_workflow_host import EmbeddedWorkflowHost
from src.gui.transmitter.main_window.navigation_pane.add_menu import AddContactProfileOrGroupMenu
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from tests.factories import create_contact, nick_to_profile_pub_key


class TestEmbeddedWorkflowHost(unittest.TestCase):
    """Exercise feature workflows inside the actual Transmitter owner and native header controls."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for embedded workflows and their owned callbacks."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prepare independent profile identities and typed backend operations without disk or worker I/O."""
        self.profile_id, self.prior_id, self.new_id = 'a' * 64, 'b' * 64, 'c' * 64
        self.profile_names = {self.profile_id: 'Shared', self.prior_id: 'Other profile'}
        self.active_profile = self.prior_id
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(traffic_masking=False, message_text_contrast=87,
                                     load_message_log_automatically=False, ask_password_for_log_access=False,
                                     auth_start_key_exchange=False, auth_create_profile=False,
                                     auth_create_join_group=False)
        self.backend.onion_service = Mock(onion_addr_user=create_contact('Local').onion_address)
        self.backend.list_profiles.side_effect = self.profiles
        self.backend.select_profile.side_effect = self.select_profile
        self.backend.create_profile.side_effect = self.create_profile
        self.backend.delete_empty_profile.side_effect = self.delete_profile
        self.backend.list_contacts.return_value = []
        self.backend.list_groups.return_value = []
        self.backend.validate_new_group_name.side_effect = self.validate_group
        self.window = TransmitterMainWindow()
        self.window._backend = self.backend
        self.window.show()
        self.pane = self.window.conversation_pane
        self.app.processEvents()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.group = GroupDisplay('Trusted group', GroupID(b'GRUP').hr_value, (self.alice.address,), True, False)
        self.backend.create_group.return_value = self.group
        self.backend.join_group.return_value = self.group

    def tearDown(self) -> None:
        """Stop active workflows before deleting the actual owner and its dialogs."""
        self.window.clear_embedded_add_contact_form(remove_placeholder=True)
        self.window.clear_embedded_group_form(remove_placeholder=True)
        self.window.clear_embedded_key_exchange(remove_add_placeholder=True)
        self.window.clear_profile_selection(committed=True)
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def profiles(self) -> list[ProfileDisplay]:
        """Return backend snapshots with one active profile."""
        return [ProfileDisplay(key, name, '', '', key == self.active_profile, True, True, 'UTC', ())
                for key, name in self.profile_names.items()]

    def select_profile(self, profile_id: str) -> None:
        """Model authoritative profile selection rather than sidebar-derived identity."""
        if profile_id not in self.profile_names:
            raise ValueError('Unknown profile')
        self.active_profile = profile_id

    def create_profile(self, name: str) -> ProfileDisplay:
        """Publish a distinct newly allocated profile through the backend boundary."""
        self.profile_names[self.new_id] = name
        return next(profile for profile in self.profiles() if profile.profile_pub_key == self.new_id)

    def delete_profile(self, profile_id: str) -> None:
        """Model deletion of only the backend-confirmed empty draft profile."""
        del self.profile_names[profile_id]
        if self.active_profile == profile_id:
            self.active_profile = self.prior_id

    @staticmethod
    def validate_group(name: str) -> None:
        """Model the backend rejecting an empty group name."""
        if not name.strip():
            raise ValidationError('Enter a group name')

    def choose_profile(self, *, new: bool = False) -> None:
        """Advance the actual profile form through its native submit control."""
        self.window.open_select_profile_dialog()
        dialog = cast(SelectProfileDialog, self.window.active_profile_selection_dialog)
        if new:
            dialog.new_radio.click()
            dialog.name_input.setText('Dedicated')
        else:
            dialog.existing_radio.click()
            dialog.profile_combo.setCurrentIndex(dialog.profile_combo.findData(self.profile_id))
        self.window.submit_add_contact_from_header()

    def public_key(self, address: str) -> MLKEM1024X448PublicKeyDisplay:
        """Bind an actual encoded key to its ordered peer and local accounts."""
        key = (bytes(range(256)) * 7)[:CryptoVarLength.HYBRID_PUBLIC_KEY]
        user = self.backend.onion_service.onion_addr_user
        encoded = encode_bound_public_key(key, bytes(PublicKeyEncoding.BASE32), address, user)
        return MLKEM1024X448PublicKeyDisplay('Backend Alice', user, address, encoded)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_stack_mounts_each_workflow_once_and_restores_the_default_when_current_is_removed(self) -> None:
        """Mounting and cleanup retain widget identity rather than treating stack positions as identities."""
        default, first, second = QWidget(), QWidget(), QWidget()
        host = EmbeddedWorkflowHost(default, self.pane.embedded_workflow_header_actions)
        host.stack.setParent(self.window)
        host.show_workflow(first)
        host.show_widget(first)
        self.assertEqual(host.stack.count(), 2)
        host.show_widget(second)
        host.remove_workflow(first)
        self.assertIs(host.stack.currentWidget(), second)
        host.remove_workflow(second)
        self.assertIs(host.stack.currentWidget(), default)
        host.show_workflow(first)
        host.remove_workflow(second, show_default=True)
        self.assertIs(host.stack.currentWidget(), default)
        host.show_widget(None)
        host.stack.deleteLater()

    def test_header_readiness_and_visibility_keep_cancel_help_and_submit_roles_separate(self) -> None:
        """A visible form cannot enable submission until its own readiness changes."""
        actions = self.pane.embedded_workflow_header_actions
        actions.set_add_contact_actions_visible(True, show_submit_actions=False)
        self.assertFalse(self.pane.add_contact_ok_button.isVisible())
        actions.set_add_contact_actions_visible(True)
        actions.set_add_contact_ok_enabled(True)
        self.assertTrue(self.pane.add_contact_ok_button.isEnabled())
        actions.set_add_contact_ok_enabled(False)
        self.assertFalse(self.pane.add_contact_ok_button.isEnabled())
        actions.set_group_form_actions_visible(True)
        actions.set_group_form_submit_enabled(True)
        self.assertTrue(self.pane.group_submit_button.isEnabled())
        actions.set_group_form_actions_visible(False)
        self.assertFalse(self.pane.group_submit_button.isEnabled())
        actions.set_psk_disclaimer_actions_visible(True)
        actions.set_psk_disclaimer_actions_visible(False)
        actions.set_key_exchange_actions_visible(True)
        actions.set_key_exchange_actions_visible(False)
        self.assertFalse(self.pane.key_exchange_ok_button.isEnabled())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_duplicate_profile_names_disable_header_submission_until_corrected(self) -> None:
        """The embedded header follows the actual profile form's name validation."""
        self.window.open_select_profile_dialog()
        dialog = cast(SelectProfileDialog, self.window.active_profile_selection_dialog)
        dialog.new_radio.click()
        dialog.name_input.setText('  SHARED  ')
        self.assertEqual(dialog.name_warning.text(), 'Profile "SHARED" already exists.')
        self.assertFalse(self.pane.add_contact_ok_button.isEnabled())
        dialog.name_input.setText('New identity')
        self.assertTrue(self.pane.add_contact_ok_button.isEnabled())
        self.backend.create_profile.assert_not_called()

    def test_profile_advance_back_and_cancel_preserve_the_bound_profile_and_draft_fields(self) -> None:
        """Returning to profiles retains account text and nickname separately from the sidebar's active profile."""
        self.choose_profile()
        first = cast(SelectProfileDialog, self.window.active_profile_selection_dialog)
        form = cast(AddContactDialog, self.window.active_add_contact_dialog)
        form._address.set_address_text('abc')
        form._nick.setText('New Friend')
        self.window.open_add_contact_dialog()
        self.assertIs(self.window.active_add_contact_dialog, form)
        self.window.cancel_add_contact_from_header()
        self.assertIs(self.pane.embedded_workflow_host.stack.currentWidget(), first)
        self.assertEqual(cast(ContactProfileChoice, self.window.contact_profile_choice).existing_profile_id, self.profile_id)
        self.window.submit_add_contact_from_header()
        restored = cast(AddContactDialog, self.window.active_add_contact_dialog)
        self.assertEqual((restored.address, restored.entered_nick), ('abc', 'New Friend'))
        self.window.cancel_add_contact_from_header()
        self.window.cancel_add_contact_from_header()
        self.assertIsNone(self.window.active_profile_selection_dialog)
        self.assertFalse(self.window.add_contact_placeholder_visible)
        self.assertEqual(self.backend.select_profile.call_args_list, [call(self.profile_id), call(self.profile_id)])
        self.assertIn(call('abc', self.profile_id), self.backend.queue_partial_tfc_address.call_args_list)

    def test_new_profile_go_back_reuses_identity_and_cancel_removes_only_the_unused_profile(self) -> None:
        """Repeated forward navigation cannot allocate another identity or delete an existing shared profile."""
        self.choose_profile(new=True)
        self.window.cancel_add_contact_from_header()
        self.window.submit_add_contact_from_header()
        self.backend.create_profile.assert_called_once_with('Dedicated')
        self.window.cancel_add_contact_from_header()
        self.window.cancel_add_contact_from_header()
        self.backend.delete_empty_profile.assert_called_once_with(self.new_id)
        self.assertEqual(self.backend.select_profile.call_args_list[-1], call(self.prior_id))
        self.assertEqual(set(self.profile_names), {self.profile_id, self.prior_id})

    def test_changed_profile_choice_discards_the_old_draft_before_binding_the_new_identity(self) -> None:
        """A changed choice cannot bind an account form to the abandoned newly created identity."""
        self.choose_profile(new=True)
        self.window.cancel_add_contact_from_header()
        selection = cast(SelectProfileDialog, self.window.active_profile_selection_dialog)
        selection.existing_radio.click()
        selection.profile_combo.setCurrentIndex(selection.profile_combo.findData(self.profile_id))
        self.window.submit_add_contact_from_header()
        self.backend.delete_empty_profile.assert_called_once_with(self.new_id)
        self.assertEqual(cast(ContactProfileChoice, self.window.contact_profile_choice).existing_profile_id, self.profile_id)
        self.assertIsNotNone(self.window.active_add_contact_dialog)

    def test_add_menu_masks_creation_and_generation_tokens_retire_superseded_flashes(self) -> None:
        """Only the latest menu action may open a workflow; masking disables every creation choice."""
        self.window.open_add_menu()
        old = cast(AddContactProfileOrGroupMenu, self.window._add_menu)
        self.window.open_add_menu()
        current = cast(AddContactProfileOrGroupMenu, self.window._add_menu)
        old.close()
        self.assertIs(self.window._add_menu, current)
        button = current.add_contact_button
        with patch('src.gui.transmitter.main_window.conversation_pane.embedded_workflow_host.CLICK_FLASH_MS', 0):
            self.window._flash_add_contact_button(button)
        generation = self.window._add_contact_flash_generation
        self.window._open_add_contact_dialog_after_flash(button, generation - 1)
        self.assertIsNone(self.window.active_profile_selection_dialog)
        self.app.processEvents()
        self.assertIsNotNone(self.window.active_profile_selection_dialog)
        self.backend.settings.traffic_masking = True
        self.window.open_add_menu()
        menu = cast(AddContactProfileOrGroupMenu, self.window._add_menu)
        for action in (menu.add_contact_button, menu.create_profile_button, menu.create_group_button, menu.join_group_button):
            self.assertFalse(action.isEnabled())
        menu.close()

    def test_group_menu_callbacks_mount_the_correct_form_and_reuse_it_until_the_kind_changes(self) -> None:
        """Create and Join retain distinct forms while repeat requests preserve an entered draft."""
        for join in (False, True):
            with self.subTest(join=join):
                self.window.open_add_menu()
                menu = cast(AddContactProfileOrGroupMenu, self.window._add_menu)
                button = menu.join_group_button if join else menu.create_group_button
                with patch('src.gui.transmitter.main_window.conversation_pane.embedded_workflow_host.CLICK_FLASH_MS', 0):
                    if join:
                        self.window._flash_join_group_button(button)
                        self.window._open_join_group_dialog_after_flash(button, self.window._add_contact_flash_generation - 1)
                    else:
                        self.window._flash_create_group_button(button)
                        self.window._open_create_group_dialog_after_flash(button, self.window._add_contact_flash_generation - 1)
                self.app.processEvents()
                dialog = cast(GroupFormDialog, self.window.active_group_dialog)
                self.assertEqual(dialog.join_existing, join)
                if join:
                    self.window._open_join_group_dialog()
                else:
                    self.window._open_create_group_dialog()
                self.assertIs(self.window.active_group_dialog, dialog)
                self.app.processEvents()
        self.window.cancel_group_form_from_header()
        self.assertIsNone(self.window.active_group_dialog)

    def test_help_routes_to_the_visible_workflow_and_closes_on_cleanup(self) -> None:
        """Help navigation describes the active profile, account or key-input stage."""
        self.window.open_key_exchange_help()
        self.window.open_select_profile_dialog()
        self.window.open_add_contact_help()
        self.assertIsNotNone(self.window._help_popover)
        self.choose_profile()
        self.window.open_add_contact_help()
        self.assertIsNotNone(self.window._help_popover)
        self.window._close_add_contact_help()
        self.window._show_psk_disclaimer(self.alice.address, 'Alice', 'Draft Alice')
        self.window.open_key_exchange_help()
        self.assertIsNotNone(self.window._help_popover)
        self.window._close_key_exchange_help()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_add_flash_rechecks_backend_and_masking_before_authentication(self) -> None:
        """Reject changed availability when the delayed add-contact action resumes."""
        self.window.open_add_menu()
        button = cast(AddContactProfileOrGroupMenu, self.window._add_menu).add_contact_button
        self.window._backend = None
        self.window._open_add_contact_dialog_after_flash(button, self.window._add_contact_flash_generation)
        self.assertEqual(self.window._status.text(), 'Transmitter backend is not ready')
        self.assertIsNone(self.window.active_profile_selection_dialog)
        self.window._backend = self.backend
        self.backend.settings.traffic_masking = True
        self.window._open_add_contact_dialog_after_flash(button, self.window._add_contact_flash_generation)
        self.assertIn('disabled during Traffic Masking', self.window._status.text())
        self.assertIsNone(self.window.active_profile_selection_dialog)

    def test_add_flash_waits_for_authentication_and_reports_rejection(self) -> None:
        """Start profile selection only after the authentication callback succeeds."""
        self.backend.settings.auth_start_key_exchange = True
        self.window.open_add_menu()
        button = cast(AddContactProfileOrGroupMenu, self.window._add_menu).add_contact_button
        with patch('src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                   'ActionAuthenticationMixin.open_action_authentication') as authenticate:
            self.window._open_add_contact_dialog_after_flash(button, self.window._add_contact_flash_generation)
        self.assertIsNone(self.window.active_profile_selection_dialog)
        authenticate.assert_called_once()
        callbacks = authenticate.call_args.kwargs
        self.assertIs(callbacks['owner'], self.window)
        self.assertIs(callbacks['anchor'], self.window.add_menu_button)
        callbacks['on_rejected']()
        self.assertEqual(self.window._status.text(), 'Key exchange authentication canceled.')
        self.assertIsNone(self.window.active_profile_selection_dialog)
        callbacks['on_authenticated']()
        self.assertIsNotNone(self.window.active_profile_selection_dialog)

    def test_contact_add_ignores_retired_form_and_unavailable_backend(self) -> None:
        """Prevent late authorized callbacks from creating a contact from a stale form."""
        self.window.open_add_contact_dialog()
        form = cast(AddContactDialog, self.window.active_add_contact_dialog)
        self.window._backend = None
        self.window._begin_contact_add(form)
        self.window._backend = self.backend
        self.window.clear_embedded_add_contact_form(remove_placeholder=True)
        self.window._begin_contact_add(form)
        self.backend.begin_mlkem1024x448_contact_add.assert_not_called()
        self.assertIsNone(self.window.active_key_exchange_dialog)

    def test_unavailable_backend_and_masking_reject_every_creation_entrypoint(self) -> None:
        """No contact, profile, group or key workflow may act without its required backend."""
        self.window._backend = None
        self.window.open_select_profile_dialog()
        self.window.open_add_contact_dialog()
        self.window._open_create_group_dialog()
        self.window._show_psk_disclaimer(self.alice.address, 'Alice', '')
        self.window.open_psk_key_exchange(self.alice.address, 'Alice')
        self.window.show_mlkem1024x448_key_exchange(self.public_key(self.alice.address), self.alice.address)
        self.assertIn('not ready', self.window._status.text())
        self.window._backend = self.backend
        self.backend.settings.traffic_masking = True
        self.window.open_select_profile_dialog()
        self.window.open_add_contact_dialog()
        self.window._open_join_group_dialog()
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.assertIsNone(self.window.active_profile_selection_dialog)
        self.assertIsNone(self.window.active_group_dialog)

    def test_profile_creation_and_discard_errors_keep_the_selection_screen_available(self) -> None:
        """Failed profile allocation or cleanup never advances under the wrong identity."""
        self.backend.create_profile.side_effect = ValidationError('duplicate')
        self.choose_profile(new=True)
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.assertIn('duplicate', self.window._status.text())
        self.backend.create_profile.side_effect = self.create_profile
        self.window.submit_add_contact_from_header()
        self.window.cancel_add_contact_from_header()
        selection = cast(SelectProfileDialog, self.window.active_profile_selection_dialog)
        selection.existing_radio.click()
        selection.profile_combo.setCurrentIndex(selection.profile_combo.findData(self.profile_id))
        self.backend.delete_empty_profile.side_effect = OSError('busy')
        self.window.submit_add_contact_from_header()
        self.assertIs(self.pane.embedded_workflow_host.stack.currentWidget(), selection)
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.assertIn('Could not remove unused profile', self.window._status.text())
        self.backend.delete_empty_profile.side_effect = self.delete_profile

    def test_public_key_exchange_is_bound_to_the_backend_contact_and_retired_without_duplicate_completion(self) -> None:
        """The backend's contact account determines selection even when the sidebar shows another contact."""
        self.backend.list_contacts.return_value = [self.bob]
        def begin_contact(_address: str, _nick: str, _kex: str) -> MLKEM1024X448PublicKeyDisplay:
            """Publish the accepted new contact before returning its public key for display."""
            self.backend.list_contacts.return_value = [self.alice, self.bob]
            return self.public_key(self.alice.address)
        self.backend.begin_mlkem1024x448_contact_add.side_effect = begin_contact
        self.choose_profile()
        form = cast(AddContactDialog, self.window.active_add_contact_dialog)
        form._address.set_address_text(self.alice.address)
        form._nick.setText('Alice')
        self.window.submit_add_contact_from_header()
        dialog = cast(QDialog, self.window.active_key_exchange_dialog)
        self.assertIsInstance(dialog, MLKEM1024X448KeyExchangeDialog)
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.backend.begin_mlkem1024x448_contact_add.assert_called_once_with(self.alice.address, 'Alice', KexMethod.MLKEM1024_X448)
        self.window.accept_key_exchange_public_key()
        dialog.reject()
        self.assertIsNone(self.window.active_key_exchange_dialog)
        self.window.show_mlkem1024x448_key_exchange(self.public_key(self.alice.address), self.alice.address)
        cast(QDialog, self.window.active_key_exchange_dialog).accept()
        self.assertEqual(self.window.selected_address, self.alice.address)

    def test_public_key_creation_failure_leaves_the_exact_address_form_open(self) -> None:
        """Backend rejection retains both the entered identity and the original form."""
        self.choose_profile()
        form = cast(AddContactDialog, self.window.active_add_contact_dialog)
        form._address.set_address_text(self.alice.address)
        self.backend.begin_mlkem1024x448_contact_add.side_effect = OSError('unavailable')
        self.window.submit_add_contact_from_header()
        self.assertIs(self.window.active_add_contact_dialog, form)
        self.assertIs(self.pane.embedded_workflow_host.stack.currentWidget(), form)
        self.assertEqual(self.window._status.text(), 'unavailable')

    def test_psk_disclaimer_go_back_and_proceed_preserve_entered_nickname_and_profile(self) -> None:
        """The PSK path selects a profile before warning and retains the entered draft on Go Back."""
        directory    = self.enterContext(TemporaryDirectory())
        warning_path = Path(directory) / 'psk_disclaimer.md'
        warning_path.write_text('# Pre-Shared Keys', encoding='utf-8')
        self.enterContext(patch('src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange'
                                '.psk_disclaimer.PSK_DISCLAIMER_PATH', warning_path))

        self.choose_profile()
        form = cast(AddContactDialog, self.window.active_add_contact_dialog)
        form._address.set_address_text(self.alice.address)
        form._nick.setText('Draft Alice')
        form._kex_type.setCurrentText(KexMethod.PSK)
        self.window.submit_add_contact_from_header()
        self.assertIsInstance(self.window.active_key_exchange_dialog, PSKDisclaimerDialog)
        self.assertEqual(cast(ContactProfileChoice, self.window.contact_profile_choice).existing_profile_id, self.profile_id)
        self.window.open_add_contact_dialog()
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.window.go_back_from_psk_disclaimer_header()
        self.assertEqual(cast(AddContactDialog, self.window.active_add_contact_dialog).entered_nick, 'Draft Alice')
        cast(AddContactDialog, self.window.active_add_contact_dialog)._kex_type.setCurrentText(KexMethod.PSK)
        self.window.submit_add_contact_from_header()
        self.window.proceed_from_psk_disclaimer_header()
        dialog = cast(QDialog, self.window.active_key_exchange_dialog)
        self.assertIsInstance(dialog, PSKKeyExchangeDialog)
        self.window.cancel_add_contact_from_header()
        self.assertIsNone(self.window.active_key_exchange_dialog)
        self.assertFalse(self.window.add_contact_placeholder_visible)

    def test_psk_accepted_completion_selects_its_captured_address(self) -> None:
        """A successful PSK completion cannot select a later sidebar recipient."""
        self.backend.list_contacts.return_value = [self.alice, self.bob]
        self.window.open_psk_key_exchange(self.alice.address, 'Alice')
        dialog = cast(PSKKeyExchangeDialog, self.window.active_key_exchange_dialog)
        dialog.accept()
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.assertIsNone(self.window.active_key_exchange_dialog)

    def test_group_submit_and_cancel_clear_only_the_active_form_and_select_the_created_group(self) -> None:
        """Backend group identity determines the returned selection; canceled drafts create no group."""
        self.backend.list_groups.return_value = [self.group]
        self.backend.list_contacts.return_value = [self.alice]
        self.window._open_create_group_dialog()
        dialog = cast(GroupFormDialog, self.window.active_group_dialog)
        dialog._name.setText('Draft group')
        card = dialog._member_cards[0]
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        card._toggle_timer.start(0)
        self.app.processEvents()
        self.window._update_group_placeholder(dialog, 'Changed draft')
        self.window.submit_group_form_from_header()
        self.assertEqual(self.window.selected_address, self.window.group_selector(self.group.group_id))
        self.assertIsNone(self.window.active_group_dialog)
        self.assertIn('Trusted group', self.window._status.text())
        self.window._open_join_group_dialog()
        self.window.cancel_group_form_from_header()
        self.backend.join_group.assert_not_called()
        self.assertIsNone(self.window.active_group_dialog)

    def test_direct_add_command_can_cancel_without_a_profile_selection_step(self) -> None:
        """The Composer's direct Add route closes its account form even without a retained profile chooser."""
        self.window.open_add_contact_dialog()
        self.assertIsNone(self.window.active_profile_selection_dialog)
        self.assertIsNotNone(self.window.active_add_contact_dialog)
        self.window.cancel_add_contact_from_header()
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.assertFalse(self.window.add_contact_placeholder_visible)
        self.assertEqual(self.window._status.text(), 'Add address cancelled')

    def test_stale_group_placeholder_cannot_rename_the_current_group_draft(self) -> None:
        """A captured update from a retired Create form cannot change the replacement Join placeholder."""
        self.window._open_create_group_dialog()
        old = cast(GroupFormDialog, self.window.active_group_dialog)
        self.window._open_join_group_dialog()
        current = cast(GroupFormDialog, self.window.active_group_dialog)
        title = self.window.conversation_title.text()
        self.window._update_group_placeholder(old, 'Old group update')
        self.assertIs(self.window.active_group_dialog, current)
        self.assertEqual(self.window.conversation_title.text(), title)

    def test_header_callbacks_after_cancellation_cannot_restart_or_commit_a_workflow(self) -> None:
        """Late header actions leave the idle conversation unchanged and perform no backend writes."""
        self.choose_profile()
        self.window.cancel_add_contact_from_header()
        self.window.cancel_add_contact_from_header()
        title = self.window.conversation_title.text()
        for callback in (self.window.cancel_add_contact_from_header,
                         self.window.submit_add_contact_from_header,
                         self.window.go_back_from_psk_disclaimer_header,
                         self.window.proceed_from_psk_disclaimer_header,
                         self.window.cancel_group_form_from_header,
                         self.window.submit_group_form_from_header,
                         self.window.open_add_contact_help,
                         self.window.accept_key_exchange_public_key):
            callback()
        self.assertIsNone(self.window.active_profile_selection_dialog)
        self.assertIsNone(self.window.active_add_contact_dialog)
        self.assertIsNone(self.window.active_group_dialog)
        self.assertIsNone(self.window.active_key_exchange_dialog)
        self.assertFalse(self.window.add_contact_placeholder_visible)
        self.assertEqual(self.window.conversation_title.text(), title)
        self.backend.create_group.assert_not_called()
        self.backend.join_group.assert_not_called()
        self.backend.begin_mlkem1024x448_contact_add.assert_not_called()

    def test_flash_completion_after_menu_dismissal_opens_only_the_requested_form(self) -> None:
        """A completed flash may outlive its menu while retaining its captured creation action."""
        for kind in ('contact', 'create', 'join'):
            with self.subTest(kind=kind):
                self.window.open_add_menu()
                menu = cast(AddContactProfileOrGroupMenu, self.window._add_menu)
                button = (menu.add_contact_button if kind == 'contact' else
                          menu.create_group_button if kind == 'create' else menu.join_group_button)
                with patch('src.gui.transmitter.main_window.conversation_pane.embedded_workflow_host.CLICK_FLASH_MS', 0):
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                menu.close()
                self.assertIsNone(self.window._add_menu)
                self.app.processEvents()
                if kind == 'contact':
                    self.assertIsNotNone(self.window.active_profile_selection_dialog)
                    self.assertIsNone(self.window.active_group_dialog)
                    self.window.clear_profile_selection(committed=True)
                else:
                    dialog = cast(GroupFormDialog, self.window.active_group_dialog)
                    self.assertEqual(dialog.join_existing, kind == 'join')
                    self.window.cancel_group_form_from_header()
        self.backend.create_profile.assert_not_called()
        self.backend.create_group.assert_not_called()
        self.backend.join_group.assert_not_called()

    def test_canceling_a_new_profile_without_a_previous_profile_discards_only_its_draft(self) -> None:
        """First-profile cancellation deletes its unused backend identity without restoring a nonexistent profile."""
        self.profile_names.clear()
        self.choose_profile(new=True)
        self.window.cancel_add_contact_from_header()
        self.window.cancel_add_contact_from_header()
        self.backend.delete_empty_profile.assert_called_once_with(self.new_id)
        self.assertEqual(self.backend.select_profile.call_args_list, [call(self.new_id)])
        self.assertEqual(self.profile_names, {})
        self.assertIsNone(self.window.contact_profile_choice)
        self.assertIsNone(self.window.active_add_contact_dialog)

    def test_background_group_draft_updates_do_not_replace_the_selected_contacts_header(self) -> None:
        """An active group draft may change while an ordinary contact owns the visible header."""
        self.backend.list_contacts.return_value = [self.alice]
        self.window.refresh_contacts()
        self.window._open_create_group_dialog()
        dialog = cast(GroupFormDialog, self.window.active_group_dialog)
        self.window.set_selected_recipient(self.alice.address)
        title = self.window.conversation_title.text()
        self.window._update_group_placeholder(dialog, 'Background group')
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.assertEqual(self.window.conversation_title.text(), title)
        self.assertIs(self.window.active_group_dialog, dialog)
        self.window.clear_embedded_group_form(remove_placeholder=False)
        self.assertIsNone(self.window.active_group_dialog)
        self.assertEqual(self.window.selected_address, self.alice.address)

    def test_clearing_an_absent_key_exchange_keeps_the_active_address_form(self) -> None:
        """Cleanup for a retired key exchange cannot return the active account form to the idle page."""
        self.choose_profile()
        form = self.window.active_add_contact_dialog
        self.window.clear_embedded_key_exchange()
        self.assertIs(self.window.active_add_contact_dialog, form)
        self.assertIs(self.pane.embedded_workflow_host.stack.currentWidget(), form)

    def test_public_key_result_without_a_contact_snapshot_retains_its_captured_address(self) -> None:
        """The returned exchange identity remains usable before a contact snapshot becomes available."""
        self.window.show_mlkem1024x448_key_exchange(self.public_key(self.alice.address), self.alice.address)
        self.assertIsNone(self.window.contact_for_address(self.alice.address))
        self.assertIsInstance(self.window.active_key_exchange_dialog, MLKEM1024X448KeyExchangeDialog)
        self.assertEqual(self.window.selected_address, self.alice.address)

    def test_invalid_group_details_show_validation_without_requesting_a_password(self) -> None:
        """Keep an incomplete group form open and ask for its required details first."""
        self.window._open_create_group_dialog()
        dialog = cast(GroupFormDialog, self.window.active_group_dialog)
        self.assertFalse(dialog.can_submit)
        self.backend.settings.auth_create_join_group = True
        with patch('src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                   'ActionAuthenticationMixin.open_action_authentication') as authenticate:
            self.window.submit_group_form_from_header()
            authenticate.assert_not_called()
        self.assertIs(self.window.active_group_dialog, dialog)
        self.backend.create_group.assert_not_called()

    def test_group_creation_waits_for_password_before_submitting_the_form(self) -> None:
        """Rejecting approval preserves the draft; approving submits the original group form."""
        self.backend.list_contacts.return_value = [self.alice]
        self.backend.list_groups.return_value = [self.group]
        self.window._open_create_group_dialog()
        dialog = cast(GroupFormDialog, self.window.active_group_dialog)
        dialog._name.setText('Draft group')
        card = dialog._member_cards[0]
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        card._toggle_timer.start(0)
        self.app.processEvents()
        self.assertTrue(dialog.can_submit)
        self.backend.settings.auth_create_join_group = True
        with patch('src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                   'ActionAuthenticationMixin.open_action_authentication') as authenticate:
            self.window.submit_group_form_from_header()
            callbacks = authenticate.call_args.kwargs
            self.assertIs(callbacks['blocked_widget'], dialog)
            self.assertIs(callbacks['anchor'], self.pane.group_submit_button)
            self.backend.create_group.assert_not_called()
            callbacks['on_rejected']()
            self.assertEqual(self.window.status_text, 'Group submission canceled.')
            self.backend.create_group.assert_not_called()
            self.assertIs(self.window.active_group_dialog, dialog)
            self.window.submit_group_form_from_header()
            authenticate.call_args.kwargs['on_authenticated']()
        self.backend.create_group.assert_called_once()
        self.assertIsNone(self.window.active_group_dialog)
        self.assertEqual(self.window.selected_address, self.window.group_selector(self.group.group_id))

    def test_delayed_group_approval_cannot_submit_a_retired_form_or_another_profile(self) -> None:
        """Keep password approval bound to the original form, backend and profile."""
        self.backend.list_contacts.return_value = [self.alice]
        self.window._open_create_group_dialog()
        dialog = cast(GroupFormDialog, self.window.active_group_dialog)
        dialog._name.setText('Draft group')
        card = dialog._member_cards[0]
        QTest.mouseClick(card, Qt.MouseButton.LeftButton)
        card._toggle_timer.start(0)
        self.app.processEvents()
        self.assertTrue(dialog.can_submit)
        self.backend.settings.auth_create_join_group = True
        profile = self.backend.onion_service.profiles.active_profile_pub_key
        for unavailable in ('backend', 'profile', 'form'):
            with self.subTest(unavailable=unavailable), patch(
                    'src.gui.transmitter.shared_ui_infrastructure.action_authentication.'
                    'ActionAuthenticationMixin.open_action_authentication') as authenticate:
                self.window.submit_group_form_from_header()
                if unavailable == 'backend':
                    self.window._backend = None
                elif unavailable == 'profile':
                    self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Other')
                else:
                    self.window.cancel_group_form_from_header()
                authenticate.call_args.kwargs['on_authenticated']()
                self.backend.create_group.assert_not_called()
                if unavailable == 'profile':
                    self.assertEqual(self.window.status_text, 'Group submission canceled: the active profile changed.')
                self.window._backend = self.backend
                self.backend.onion_service.profiles.active_profile_pub_key = profile
