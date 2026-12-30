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

from collections.abc import Callable
from dataclasses import replace
from functools import partial
from typing import cast, Literal, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QEventLoop, Qt
from PySide6.QtWidgets import QApplication, QMessageBox, QWidget

from src.common.entities.group_id import GroupID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FileReceptionMode, KexMethod, TxCommand
from src.common.types_custom import BoolRequireActionAuthentication
from src.database.rekeying import RekeyingError
from src.gui.common.message_history_popover import MessageHistoryNotFoundPopover
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle, show_anchored_popover
from src.gui.common.widgets.dialogs import ChangeMasterPasswordPopover, show_modeless_question
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import ContactSettingsCard, KeyExchangeMethodPopover
from src.gui.transmitter.main_window.conversation_pane.command_feedback_popover import CommandFeedbackPopover
from src.gui.transmitter.main_window.conversation_pane.contact_setting_state import (
    FILE_RECEPTION_COMMAND_MODES,
    contact_setting_enabled,
    contact_setting_values,
)
from src.gui.transmitter.main_window.conversation_pane.history_date_popover import HistoryDatePopover
from src.gui.transmitter.main_window.wipe_confirmation_popover import WipeConfirmationPopover
from src.gui.transmitter.settings.settings_models import SettingChangePreview
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import position_action_authentication_popover
from src.gui.transmitter.statics import (
    DOUBLE_SPACE_ACTION_CLEAR_LOG,
    DOUBLE_SPACE_ACTION_DESELECT_CONTACT,
    DOUBLE_SPACE_ACTION_EXIT,
    DOUBLE_SPACE_ACTION_LOCK,
    DOUBLE_SPACE_ACTION_NOTHING,
    SYSTEM_LOG_ACCOUNT,
)

if TYPE_CHECKING:
    from src.common.entities.window_uid import WindowUID
    from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


COMPOSER_COMMAND_ERRORS = (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError)


def _as_transmitter_window(mixin: 'ComposerCommandsMixin') -> 'TransmitterMainWindow':
    """Narrow the command mixin to its concrete Transmitter host."""
    return cast('TransmitterMainWindow', mixin)


class ComposerCommandsMixin:
    """Composer command dispatch and command-side recipient operations."""

    def __init__(self) -> None:
        """Initialize composer command dialogs and pending history requests."""
        super().__init__()

        # Destructive-action and command-feedback popovers.
        self._wipe_confirmation_popover      : O[WipeConfirmationPopover]     = None
        self._command_feedback_popover       : O[CommandFeedbackPopover]      = None
        self._change_master_password_popover : O[ChangeMasterPasswordPopover] = None

        # Contact key-replacement selection.
        self._key_exchange_method_popover        : O[KeyExchangeMethodPopover] = None
        self._key_exchange_method_anchor         : O[QWidget]                  = None
        self._key_exchange_method_blocked_widget : O[QWidget]                  = None

        # Stored-message requests and their empty-result feedback.
        self.history_date_picker = AnchoredPopoverHandle(_as_transmitter_window(self))

        self._message_history_requests_in_flight : set[str]                         = set()
        self._message_history_notice_popover     : O[MessageHistoryNotFoundPopover] = None
        self._message_history_notice_anchor      : O[QWidget]                       = None
        self._message_history_notice_address     : O[str]                           = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      GUI interaction: command routing                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def process_double_space_action(self) -> None:
        """Run the configured two-space composer action."""
        window = _as_transmitter_window(self)
        action = window.display_settings.double_space_action

        if action == DOUBLE_SPACE_ACTION_NOTHING:
            return

        if action == DOUBLE_SPACE_ACTION_DESELECT_CONTACT:
            self._clear_conversation()
            return

        if action == DOUBLE_SPACE_ACTION_CLEAR_LOG:
            self._reset_conversation()
            return

        if action == DOUBLE_SPACE_ACTION_LOCK:
            window.message_input.clear()
            window.lock_requested.emit()
            return

        if action == DOUBLE_SPACE_ACTION_EXIT:
            self._request_exit()
            return

    def process_composer_command(self, command: str) -> None:
        """Process slash commands supported by the GUI composer."""
        window = _as_transmitter_window(self)
        stripped_command = command.strip()
        command_name = stripped_command[1:].split(maxsplit=1)[0] if len(stripped_command) > 1 else ''

        # Keep whisper plaintext out of command history, including failed attempts.
        if command_name == TxCommand.WHISPER:
            window.append_system_log(f'/{TxCommand.WHISPER}')
        else:
            window.append_system_log(stripped_command or command)

        # Reject trailing text before a no-argument command can prompt or act.
        if command_name in ('file', TxCommand.ABOUT, TxCommand.ADD, TxCommand.CONNECT,
                            TxCommand.SETTINGS, TxCommand.LOCALKEY, TxCommand.VERIFY, TxCommand.CMD,
                            TxCommand.PSK, TxCommand.CLEAR, TxCommand.RESET,
                            TxCommand.CF, TxCommand.CM, TxCommand.EXIT, TxCommand.WIPE):
            if self._command_argument(stripped_command):
                window.set_status(f'Error: /{command_name} does not accept arguments.')
                return

        # Route commands by responsibility so each branch has a single state boundary.
        if self._process_application_command(command_name):
            return
        if self._process_recipient_command(command_name, stripped_command):
            return
        if self._process_system_command(command_name, stripped_command):
            return

        window.set_status(f'Command /{command_name} is not implemented in the GUI yet.')

    def _process_application_command(self, command_name: str) -> bool:
        """Open application views and actions that do not modify recipient state."""
        window = _as_transmitter_window(self)

        if command_name == 'file':
            window.send_file()
            return True

        if command_name == TxCommand.ABOUT:
            window.open_about()
            window.message_input.clear()
            return True

        if command_name == TxCommand.ADD:
            window.open_add_contact_dialog()
            window.message_input.clear()
            return True

        if command_name == TxCommand.CONNECT:
            window.open_onion_service()
            window.message_input.clear()
            return True

        if command_name == TxCommand.SETTINGS:
            window.open_settings()
            window.message_input.clear()
            return True

        if command_name == TxCommand.LOCALKEY:
            if window.backend is None:
                window.set_status('Transmitter backend is not ready')
                return True
            window.request_new_local_key(from_composer=True)
            window.message_input.clear()
            return True

        if command_name == TxCommand.VERIFY:
            window.open_key_verification()
            window.message_input.clear()
            return True

        if command_name == TxCommand.CMD:
            window.select_contact_address(SYSTEM_LOG_ACCOUNT)
            window.message_input.clear()
            return True

        return False

    def _process_recipient_command(self, command_name: str, command: str) -> bool:
        """Apply commands whose meaning depends on a contact or group selection."""
        window = _as_transmitter_window(self)

        if command_name in (TxCommand.LOGGING, TxCommand.STORE, TxCommand.NOTIFY):
            self._process_contact_setting_command(command_name, command)
            return True

        if command_name in (TxCommand.HISTORY, TxCommand.EXPORT):
            self._process_log_access_command(command_name, command)
            return True

        if command_name == TxCommand.RM:
            self._process_remove_contact_command(command)
            return True

        if command_name == TxCommand.RMLOGS:
            self._process_remove_logs_command(command)
            return True

        if command_name == TxCommand.PSK:
            self._process_psk_command()
            return True

        if command_name == TxCommand.WHISPER:
            self._process_whisper_command(command)
            return True

        if command_name == TxCommand.MSG:
            if self._process_msg_command(self._command_argument(command)):
                window.message_input.clear()
            return True

        if command_name == TxCommand.NICK:
            self._process_nick_command(command)
            return True

        if command_name == TxCommand.CLEAR:
            self._clear_conversation()
            return True

        if command_name == TxCommand.RESET:
            self._reset_conversation()
            return True

        return False

    def _process_system_command(self, command_name: str, command: str) -> bool:
        """Handle transfer control, password changes, exit, and wipe."""
        window = _as_transmitter_window(self)

        if command_name in (TxCommand.CF, TxCommand.CM):
            self._process_cancel_transfer_command(command_name)
            return True

        if command_name == TxCommand.PASSWD:
            self._process_passwd_command(command)
            return True

        if command_name == TxCommand.EXIT:
            self._request_exit()
            return True

        if command_name == TxCommand.WIPE:
            window.request_wipe()
            return True

        return False

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Backend connection: system control                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _process_cancel_transfer_command(self, command_name: str) -> None:
        """Cancel queued traffic-masked file or long message packets."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            if command_name == TxCommand.CF:
                message = backend.cancel_file_transfer()
            else:
                message = backend.cancel_message_transfer()
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            window.update_conversation_state()
            return

        window.message_input.clear()
        window.set_status(message)
        window.update_conversation_state()

    def _request_exit(self) -> None:
        """Queue TFC-wide exit and notify the main window."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            backend.request_exit()
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return

        window.message_input.clear()
        window.message_input.setEnabled(False)
        window.file_button.setEnabled(False)
        window.send_button.setEnabled(False)
        window.set_status('Exit queued')
        window.exit_requested.emit()

    def request_wipe(self) -> None:
        """Confirm and queue TFC-wide wipe."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if backend.settings.auth_wipe:
            window.open_action_authentication(owner            = window,
                                              anchor           = window.main_menu_button,
                                              on_authenticated = self._queue_wipe,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'right',
                                              description      = 'Permanently wipe TFC data on all three computers and shut down systems.',
                                              on_rejected      = partial(window.set_status, 'Wipe authentication canceled.'))
            return

        active_popover = self._wipe_confirmation_popover
        if active_popover is not None:
            window.position_wipe_confirmation_popover()
            active_popover.raise_()
            return

        popover = WipeConfirmationPopover(window)
        self._wipe_confirmation_popover = popover
        popover.accepted.connect(self._queue_wipe)
        popover.rejected.connect(partial(window.set_status, 'Wipe command aborted.'))
        popover.finished.connect(partial(self._clear_wipe_confirmation_popover, popover))
        window.position_wipe_confirmation_popover()

    def _queue_wipe(self) -> None:
        """Request the backend wipe and update the local shutdown state."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            backend.request_wipe()
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return

        self._handle_wipe_requested()

    def _clear_wipe_confirmation_popover(self,
                                         popover : WipeConfirmationPopover,
                                         _result : int = 0,
                                         ) -> None:
        """Release the Wipe confirmation popover after it closes."""
        if self._wipe_confirmation_popover is popover:
            self._wipe_confirmation_popover = None

    def position_wipe_confirmation_popover(self) -> None:
        """Keep the Wipe confirmation attached to its invoking control."""
        window  = _as_transmitter_window(self)
        popover = self._wipe_confirmation_popover
        if popover is None:
            return

        show_anchored_popover(window, popover, window.main_menu_button)

    def _handle_wipe_requested(self) -> None:
        """Disable composer and wait for the wipe command to leave Transmitter."""
        window = _as_transmitter_window(self)
        window.message_input.clear()
        window.message_input.setEnabled(False)
        window.file_button.setEnabled(False)
        window.send_button.setEnabled(False)
        window.set_status('Wipe queued')
        window.exit_requested.emit()

    @staticmethod
    def _command_argument(command: str) -> str:
        """Return the first command argument as a single selector string."""
        parts = command.split(maxsplit=1)
        return parts[1].strip() if len(parts) > 1 else ''

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Recipient Settings                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _process_msg_command(self, selector: str) -> bool:
        """Select a contact or group by name, full id/account, or unique address prefix."""
        window = _as_transmitter_window(self)
        if selector == '':
            window.set_status('Error: No recipient specified.')
            return False

        recipient_selector = self._resolve_msg_recipient(selector)
        if recipient_selector is None:
            return False

        return window.select_contact_address(recipient_selector)

    def _process_whisper_command(self, command: str) -> None:
        """Send the command argument as a whisper message."""
        window  = _as_transmitter_window(self)
        message = self._command_argument(command)
        if message == '':
            window.set_status('Error: No whisper message specified.')
            return

        window.queue_message_text(message, whisper=True)

    def _process_contact_setting_command(self, command_name: str, command: str) -> None:
        """Process /logging, /store, and /notify from the GUI composer."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        parts = command.split()
        if len(parts) < 2:
            window.set_status('Error: missing setting value.')
            return

        options = 'on|manual|off' if command_name == TxCommand.STORE else 'on|off'
        if len(parts) > 3:
            window.set_status(f'Error: Usage: /{command_name} {options} [all].')
            return

        setting_value = parts[1]
        if setting_value not in options.split('|'):
            window.set_status('Error: Invalid setting value.')
            return

        apply_all = False
        if len(parts) >= 3:
            if parts[2] != 'all':
                window.set_status("Error: Second parameter can only be 'all'.")
                return
            apply_all = True

        address = None if apply_all else window.selected_address
        if not apply_all and (address is None or window.is_special_window_address(address) or window.is_group_selector(address)):
            window.set_status('No contact selected')
            return

        enabled: bool | FileReceptionMode = (FILE_RECEPTION_COMMAND_MODES[setting_value]
                                            if command_name == TxCommand.STORE else setting_value == 'on')
        if self._contact_setting_already_has_state(command_name, enabled, apply_all, address):
            self._show_contact_setting_unchanged(command_name, enabled, apply_all, address)
            window.message_input.clear()
            return

        authentication_settings: dict[str, BoolRequireActionAuthentication] = {
            TxCommand.LOGGING: backend.settings.auth_contact_message_logging,
            TxCommand.STORE:   backend.settings.auth_contact_file_reception,
            TxCommand.NOTIFY:  backend.settings.auth_contact_notifications,
        }
        requires_authentication = authentication_settings[command_name]
        apply_setting = partial(
            self._apply_contact_setting_command, command_name, enabled, apply_all, address)
        if requires_authentication:
            setting_name = self._contact_setting_name(command_name)
            scope        = self._contact_setting_scope(command_name, apply_all, address)
            window.open_action_authentication(owner            = window,
                                              anchor           = window.conversation_title,
                                              on_authenticated = apply_setting,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'left',
                                              description      = f'Change {setting_name.lower()} for {scope}.',
                                              changes          = (self._contact_setting_change_preview(command_name, enabled, apply_all, address),),
                                              on_rejected      = partial(window.set_status, 'Contact setting authentication canceled.'))
            return

        apply_setting()

    def _apply_contact_setting_command(self,
                                       command_name : str,
                                       enabled      : bool | FileReceptionMode,
                                       apply_all    : bool,
                                       address      : O[str],
                                       ) -> None:
        """Apply a validated contact-setting command after any authentication."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            updated_contacts = backend.change_contact_setting(command_name,
                                                              enabled,
                                                              apply_all,
                                                              address)
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return

        if apply_all and command_name != TxCommand.STORE:
            # Mirror the backend-wide setting change in each cached group display.
            for group in window.groups_by_id.values():
                if command_name == TxCommand.LOGGING:
                    updated_group = replace(group, log_messages=bool(enabled))
                else:
                    updated_group = replace(group, notifications=bool(enabled))
                window.apply_group_display(updated_group)

        window.apply_contact_displays(updated_contacts)
        window.message_input.clear()
        window.set_status(self._contact_setting_status(command_name,
                                                       enabled,
                                                       apply_all,
                                                       address))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                   Styling / presentation: setting feedback                │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _contact_setting_name(command_name: str) -> str:
        """Return the human-readable setting controlled by a composer command."""
        setting_names: dict[str, str] = {
            TxCommand.LOGGING : 'Message logging',
            TxCommand.STORE   : 'File reception',
            TxCommand.NOTIFY  : 'Unread messages counter',
        }
        return setting_names[command_name]

    def _contact_setting_scope(self,
                               command_name : str,
                               apply_all    : bool,
                               address      : O[str],
                               ) -> str:
        """Return the recipient scope described by an authenticated command."""
        window = _as_transmitter_window(self)
        if apply_all:
            return ('all contacts'
                    if command_name == TxCommand.STORE
                    else 'all contacts and groups')
        contact = window.contacts_by_address.get(address or '')
        return contact.nick if contact is not None else 'the selected contact'

    def _contact_setting_already_has_state(self,
                                           command_name : str,
                                           enabled      : bool | FileReceptionMode,
                                           apply_all    : bool,
                                           address      : O[str],
                                           ) -> bool:
        """Return True when a setting command would not change any recipient."""
        window = _as_transmitter_window(self)
        if command_name == TxCommand.STORE:
            assert isinstance(enabled, FileReceptionMode)

        if not apply_all:
            contact = window.contacts_by_address.get(address or '')
            return contact is not None and contact_setting_enabled(command_name, contact) == enabled

        values = contact_setting_values(command_name,
                                         window.contacts_by_address.values(),
                                         window.groups_by_id.values())
        return bool(values) and all(value == enabled for value in values)

    def _show_contact_setting_unchanged(self,
                                        command_name : str,
                                        enabled      : bool | FileReceptionMode,
                                        apply_all    : bool,
                                        address      : O[str],
                                        ) -> None:
        """Show title-anchored feedback for a contact-setting no-op."""
        window  = _as_transmitter_window(self)
        state   = enabled.label if isinstance(enabled, FileReceptionMode) else 'enabled' if enabled else 'disabled'
        scope   = self._contact_setting_scope(command_name, apply_all, address)
        message = f'{self._contact_setting_name(command_name)} is already {state} for {scope}'
        current = self._command_feedback_popover

        if current is not None:
            current.dismiss()

        popover = CommandFeedbackPopover(window, message)
        self._command_feedback_popover = popover
        popover.finished.connect(partial(self._clear_command_feedback_popover, popover))
        popover.show()
        window.position_command_feedback_popover()
        popover.raise_()
        window.set_status(message)

    def position_command_feedback_popover(self) -> None:
        """Keep command no-op feedback below the selected conversation title."""
        window  = _as_transmitter_window(self)
        popover = self._command_feedback_popover
        if popover is not None:
            position_action_authentication_popover(window, popover, window.conversation_title)

    def _clear_command_feedback_popover(self,
                                        popover : CommandFeedbackPopover,
                                        _result : int = 0,
                                        ) -> None:
        """Release a completed command feedback popover."""
        if self._command_feedback_popover is popover:
            self._command_feedback_popover = None

    def _contact_setting_change_preview(self,
                                        command_name : str,
                                        enabled      : bool | FileReceptionMode,
                                        apply_all    : bool,
                                        address      : O[str],
                                        ) -> SettingChangePreview:
        """Build the old/new value shown in command authentication."""
        window = _as_transmitter_window(self)
        if apply_all:
            values = contact_setting_values(command_name,
                                            window.contacts_by_address.values(),
                                            window.groups_by_id.values())
        else:
            contact = window.contacts_by_address.get(address or '')
            values  = [contact_setting_enabled(command_name, contact)] if contact is not None else []

        if command_name == TxCommand.STORE:
            assert isinstance(enabled, FileReceptionMode)
            labels   = {cast(FileReceptionMode, value).label for value in values}
            previous = next(iter(labels)) if len(labels) == 1 else 'Mixed' if labels else 'No recipients'
            new      = enabled.label
        else:
            if values:
                previous = 'On' if all(values) else 'Mixed' if any(values) else 'Off'
            else:
                previous = 'No recipients' if apply_all else 'Off'
            new = 'On' if enabled else 'Off'

        name = self._contact_setting_name(command_name)
        if apply_all:
            name = f'{name} ({self._contact_setting_scope(command_name, True, None)})'
        return SettingChangePreview(name     = name,
                                    previous = previous,
                                    new      = new)

    def _contact_setting_status(self,
                                command_name : str,
                                enabled      : bool | FileReceptionMode,
                                apply_all    : bool,
                                address      : O[str]
                                ) -> str:
        """Return a concise status line for a changed contact setting."""
        window       = _as_transmitter_window(self)
        setting_name = self._contact_setting_name(command_name)
        if isinstance(enabled, FileReceptionMode):
            state = f'set to “{enabled.label}”'
        else:
            state = 'enabled' if enabled else 'disabled'

        if apply_all:
            scope = 'all contacts'
            if command_name in (TxCommand.LOGGING, TxCommand.NOTIFY):
                scope = 'all contacts and groups'
            return f'{setting_name} {state} for {scope}'

        contact = window.contacts_by_address.get(address or '')
        target  = contact.nick if contact is not None else 'selected contact'
        return f'{setting_name} {state} for {target}'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Password and PSK Commands                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _process_passwd_command(self, command: str) -> None:
        """Process /passwd tx and /passwd rx from the GUI composer."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        parts = command.split()
        if len(parts) < 2:
            window.set_status("Error: No target-system ('tx' or 'rx') specified.")
            return

        if len(parts) > 2:
            window.set_status("Error: Expected exactly one target system ('tx' or 'rx').")
            return

        target = parts[1].lower()
        if target == 'tx':
            window.change_transmitter_master_password(on_success=window.message_input.clear)
            return

        if target == 'rx':
            try:
                backend.queue_receiver_master_password_change()
            except COMPOSER_COMMAND_ERRORS as error:
                window.set_status(str(error))
                return

            window.message_input.clear()
            window.set_status('Receiver master password change queued')
            return

        window.set_status('Error: Invalid target system.')

    def _process_psk_command(self) -> None:
        """Process /psk from the GUI composer."""
        window = _as_transmitter_window(self)
        if window.backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        address = window.selected_address
        if (address is None
                or window.is_special_window_address(address)
                or window.is_group_selector(address)):
            window.set_status('No contact selected')
            return

        contact = window.contacts_by_address[address]
        if not contact.uses_psk:
            window.set_status(f'Error: The current key was exchanged with {KexMethod.MLKEM1024_X448}.')
            return

        if contact.psk_available:
            window.set_status(f"Contact PSK for '{contact.nick}' has already been imported.")
            return

        command_text = window.message_input.toPlainText()

        def clear_import_command() -> None:
            """Clear only the unchanged command after its import request is queued."""
            if window.selected_address == address and window.message_input.toPlainText() == command_text:
                window.message_input.clear()

        window.start_contact_psk_import(contact.address, window.verification_button,
                                        on_success=clear_import_command)

    def change_transmitter_master_password(self,
                                           on_success : O[Callable[[], None]] = None,
                                           ) -> None:
        """Open and apply Transmitter master-password change popover."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        active_backend = backend

        if self._change_master_password_popover is not None:
            self._change_master_password_popover.reject()
            return

        popover = ChangeMasterPasswordPopover(window)
        self._change_master_password_popover = popover

        def show_progress(message: str) -> None:
            """Paint a muted progress update without accepting other user input."""
            popover.show_progress(message)
            window.position_change_master_password_popover()
            cast(QApplication, QApplication.instance()).processEvents(QEventLoop.ProcessEventsFlag.ExcludeUserInputEvents)

        def change_password(current_password: str, new_password: str) -> None:
            """Apply the master-password change from the active popover."""
            try:
                active_backend.change_transmitter_master_password(
                    current_password, new_password, show_progress)
            except RekeyingError as error:
                popover.show_caution(str(error))
                error_box = QMessageBox(QMessageBox.Icon.Critical, 'Restart required', str(error),
                                       QMessageBox.StandardButton.Close, window.window())
                error_box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
                error_box.finished.connect(lambda _result: window.window().close())
                error_box.open()
                return
            except COMPOSER_COMMAND_ERRORS as error:
                popover.show_caution(str(error))
                window.position_change_master_password_popover()
                return

            popover.show_success()
            window.position_change_master_password_popover()
            window.set_status('Master password changed')
            if on_success is not None:
                on_success()

        popover.submitted.connect(change_password)
        popover.rejected.connect(partial(window.set_status, 'Master password change canceled'))
        popover.finished.connect(partial(self.clear_change_master_password_popover, popover))
        window.position_change_master_password_popover()

    def clear_change_master_password_popover(self,
                                             popover : ChangeMasterPasswordPopover,
                                             _result : int = 0,
                                             ) -> None:
        """Release the change-master-password popover reference."""
        if self._change_master_password_popover is popover:
            self._change_master_password_popover = None

    def position_change_master_password_popover(self) -> None:
        """Keep the password workflow anchored to the hamburger button."""
        window  = _as_transmitter_window(self)
        popover = self._change_master_password_popover
        if popover is not None:
            show_anchored_popover(window, popover, window.main_menu_button)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Recipient Removal                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _process_remove_contact_command(self, command: str) -> None:
        """Process /rm from the GUI composer."""
        window = _as_transmitter_window(self)
        if window.backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        selector = self._command_argument(command)
        if selector == '':
            window.set_status('Error: No address or group specified.')
            return

        resolved_recipient = self._resolve_msg_recipient(selector)
        if resolved_recipient is None:
            return
        recipient: str = resolved_recipient

        if recipient != window.selected_address and not window.select_contact_address(recipient):
            return

        self.request_recipient_removal(recipient, on_success=window.message_input.clear)

    def request_recipient_removal(self,
                                  recipient  : str,
                                  *,
                                  on_success : O[Callable[[], None]] = None,
                                  ) -> None:
        """Authenticate or confirm removal of a contact address or group selector."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if window.is_group_selector(recipient):
            group_id = window.group_id_from_selector(recipient)
            group    = window.groups_by_id.get(group_id)
            if group is None:
                window.set_status(f"Error: Unknown group '{group_id}'.")
                return

            title                   = 'Delete group'
            display_name            = group.name
            remove_recipient        = partial(window.remove_group_for_id, group_id, on_success=on_success, confirm=False)
            authentication_required = window.group_action_requires_authentication('remove_group')
        else:
            contact = window.contacts_by_address.get(recipient)
            if contact is None:
                window.set_status('Contact no longer exists.')
                return

            title                   = 'Delete contact'
            display_name            = contact.nick
            remove_recipient        = partial(self._remove_contact_for_address, contact.address, on_success=on_success, confirm=False)
            authentication_required = window.contact_action_requires_authentication('remove_contact')

        active_backend: 'TransmitterBackend' = backend
        profile_pub_key = active_backend.onion_service.profiles.active_profile_pub_key

        def remove_from_profile() -> None:
            """Keep the authorized removal bound to the profile that owns the conversation."""
            if (window.backend is not active_backend
                    or active_backend.onion_service.profiles.active_profile_pub_key != profile_pub_key):
                window.set_status('Deletion canceled because the active profile changed.')
                return
            remove_recipient()

        self._open_destructive_action_confirmation(on_authorized           = remove_from_profile,
                                                   authentication_required = authentication_required,
                                                   title                   = title,
                                                   description             = f"{title} '{display_name}'.",
                                                   confirm_text            = title,
                                                   rejection_status        = 'Deletion canceled.')

    def _process_remove_logs_command(self, command: str) -> None:
        """Process /rmlogs from the GUI composer."""
        window = _as_transmitter_window(self)
        if window.backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        selector = self._command_argument(command)
        if selector == '':
            window.set_status('Error: No contact or group specified.')
            return

        resolved_recipient = self._resolve_msg_recipient(selector)
        if resolved_recipient is None:
            return
        recipient: str = resolved_recipient

        if window.is_group_selector(recipient):
            group_id     = window.group_id_from_selector(recipient)
            display_name = window.groups_by_id[group_id].name
        else:
            contact      = window.contacts_by_address[recipient]
            display_name = contact.nick

        if recipient != window.selected_address and not window.select_contact_address(recipient):
            return

        remove_logs = partial(
            self._remove_logs_for_selector,
            window.backend_recipient(recipient),
            display_name = display_name,
            on_success   = window.message_input.clear,
            confirm      = False)
        description = f"Remove message logs for '{display_name}'."

        # Log deletion uses the same protected boundary as recipient removal.
        self._open_destructive_action_confirmation(on_authorized           = remove_logs,
                                                   authentication_required = window.contact_action_requires_authentication('remove_logs'),
                                                   title                   = 'Remove logs',
                                                   description             = description,
                                                   confirm_text            = 'Remove logs',
                                                   rejection_status        = 'Log file removal aborted.')

    def _open_destructive_action_confirmation(self,
                                              on_authorized           : Callable[[], None],
                                              authentication_required : bool,
                                              title                   : str,
                                              description             : str,
                                              confirm_text            : str,
                                              rejection_status        : str,
                                              ) -> None:
        """Protect a destructive recipient action with authentication or confirmation."""
        window      = _as_transmitter_window(self)
        on_rejected = partial(window.set_status, rejection_status)

        if authentication_required:
            window.open_action_authentication(owner            = window,
                                              anchor           = window.conversation_title,
                                              on_authenticated = on_authorized,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'left',
                                              description      = description,
                                              on_rejected      = on_rejected)
            return

        window.open_action_confirmation(owner           = window,
                                        anchor          = window.conversation_title,
                                        on_confirmed    = on_authorized,
                                        title           = title,
                                        description     = description,
                                        confirm_text    = confirm_text,
                                        arrow_edge      = 'top',
                                        arrow_alignment = 'left',
                                        on_rejected     = on_rejected)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Replacement Key Exchange                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def start_new_key_exchange_from_contact_settings(self, popover: ContactSettingsCard, address: str) -> None:
        """Authenticate, then let the user choose the replacement key type."""
        window       = _as_transmitter_window(self)
        contact      = window.contacts_by_address.get(address)
        display_name = contact.nick if contact is not None else address

        def choose_method() -> None:
            """Open method selection only after any required authentication."""
            self._open_key_exchange_method_selector(popover, address, display_name)

        if window.contact_action_requires_authentication('start_new_key_exchange'):
            window.open_action_authentication(owner            = window,
                                              anchor           = popover.start_key_exchange_button,
                                              on_authenticated = choose_method,
                                              arrow_edge       = 'bottom',
                                              arrow_alignment  = 'left',
                                              description      = f"Choose new key-exchange keys for '{display_name}'.",
                                              background       = popover.AUTHENTICATION_BACKGROUND,
                                              blocked_widget   = popover,
                                              on_rejected      = partial(window.set_status, 'New key exchange authentication canceled.'))
            return

        choose_method()

    def _open_key_exchange_method_selector(self,
                                           settings_popover : ContactSettingsCard,
                                           address          : str,
                                           display_name     : str,
                                           ) -> None:
        """Open the method choice without changing contact or key state."""
        window  = _as_transmitter_window(self)
        current = self._key_exchange_method_popover
        if current is not None:
            current.reject()

        popover = KeyExchangeMethodPopover(window, display_name)

        self._key_exchange_method_popover        = popover
        self._key_exchange_method_anchor         = settings_popover.start_key_exchange_button
        self._key_exchange_method_blocked_widget = settings_popover
        settings_popover.setEnabled(False)

        def start_selected_method(method: str) -> None:
            """Start the selected method while retaining the settings owner."""
            self._start_new_key_exchange_for_address(
                address,
                kex_type   = method,
                on_success = settings_popover.reject,
                on_done    = partial(window.set_contact_settings_status_if_open, settings_popover))

        popover.method_selected.connect(start_selected_method)
        popover.rejected.connect(partial(window.set_status, 'New key exchange canceled.'))
        popover.finished.connect(partial(self._clear_key_exchange_method_popover, popover))
        popover.show()
        window.position_key_exchange_method_popover()
        popover.raise_()

    def position_key_exchange_method_popover(self) -> None:
        """Keep the method selector attached to Start New Key Exchange."""
        window  = _as_transmitter_window(self)
        popover = self._key_exchange_method_popover
        anchor  = self._key_exchange_method_anchor
        if popover is None or anchor is None:
            return
        position_action_authentication_popover(window, popover, anchor)

    def _clear_key_exchange_method_popover(self,
                                           popover : KeyExchangeMethodPopover,
                                           _result : int = 0,
                                           ) -> None:
        """Release the method selector and restore its settings surface."""
        if self._key_exchange_method_popover is not popover:
            return
        self._key_exchange_method_popover = None
        self._key_exchange_method_anchor  = None

        blocked_widget = self._key_exchange_method_blocked_widget

        self._key_exchange_method_blocked_widget = None
        cast(QWidget, blocked_widget).setEnabled(True)

    def dismiss_key_exchange_method_for_owner(self, owner: ContactSettingsCard) -> None:
        """Dismiss the method selector when its settings surface closes."""
        anchor = self._key_exchange_method_anchor
        if anchor is owner or (anchor is not None and owner.isAncestorOf(anchor)):
            cast(KeyExchangeMethodPopover, self._key_exchange_method_popover).dismiss()

    def _start_new_key_exchange_for_address(self,
                                            address    : str,
                                            kex_type   : str,
                                            on_success : O[Callable[[], None]] = None,
                                            on_done    : O[Callable[[], None]] = None,
                                            ) -> None:
        """Start the selected replacement key exchange for an existing contact."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            if on_done is not None:
                on_done()
            return

        try:
            if kex_type == KexMethod.PSK:
                contact = backend.start_new_psk_key_exchange(address)
                if on_success is not None:
                    on_success()
                window.open_psk_key_exchange(contact.address, contact.nick)
                if on_done is not None:
                    on_done()
                return

            if kex_type == KexMethod.MLKEM1024_X448:
                public_key = backend.start_new_mlkem1024x448_key_exchange(address)
                if on_success is not None:
                    on_success()
                window.show_mlkem1024x448_key_exchange(
                    public_key, select_address=public_key.contact_address)
                if on_done is not None:
                    on_done()
                return

            raise ValueError('Unsupported key-exchange method.')
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            if on_done is not None:
                on_done()

    def remove_logs_from_contact_settings(self, popover: ContactSettingsCard, selector: str) -> None:
        """Authenticate log removal from contact settings."""
        window       = _as_transmitter_window(self)
        contact      = window.contacts_by_address.get(selector)
        display_name = contact.nick if contact is not None else selector

        refresh_settings_status = partial(window.set_contact_settings_status_if_open, popover)
        window.authenticate_or_confirm_contact_action(popover         = popover,
                                                      action          = 'remove_logs',
                                                      anchor          = popover.remove_logs_button,
                                                      on_authorized   = partial(self._remove_logs_for_selector,
                                                                                selector,
                                                                                display_name = display_name,
                                                                                on_done      = refresh_settings_status,
                                                                                confirm      = False),
                                                      title           = 'Remove logs',
                                                      arrow_alignment = 'center',
                                                      description     = f"Remove message logs for '{display_name}'.",
                                                      confirm_text    = 'Remove logs')

    def _remove_logs_for_selector(self,
                                  selector     : str | GroupID,
                                  display_name : O[str]                = None,
                                  on_success   : O[Callable[[], None]] = None,
                                  on_done      : O[Callable[[], None]] = None,
                                  confirm      : bool                  = True,
                                  ) -> None:
        """Confirm and remove logs for selector."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            if on_done is not None:
                on_done()
            return
        active_backend = backend

        target = display_name if display_name is not None else selector

        def remove_logs() -> None:
            """Remove message logs and clear matching transcript state."""
            try:
                result = active_backend.remove_message_log(selector)
            except COMPOSER_COMMAND_ERRORS as error:
                window.set_status(str(error))
                if on_done is not None:
                    on_done()
                return

            history_selector = window.group_selector(selector.hr_value) if isinstance(selector, GroupID) else selector
            history_address  = self._message_history_address_for_selector(history_selector)
            if history_address is not None:
                window.clear_message_history(history_address)
                if window.selected_address == history_address:
                    window.render_message_history(history_address)
            window.set_status(result)
            if on_success is not None:
                on_success()
            if on_done is not None:
                on_done()

        def reject_remove_logs() -> None:
            """Report that log removal was canceled."""
            window.set_status('Log file removal aborted.')
            if on_done is not None:
                on_done()

        if confirm:
            show_modeless_question(window,
                                   'Remove logs',
                                   f"Remove logs for '{target}'?",
                                   remove_logs,
                                   reject_remove_logs)
        else:
            remove_logs()

    def remove_contact_from_contact_settings(self, popover: ContactSettingsCard, address: str) -> None:
        """Authenticate contact removal from contact settings."""
        window       = _as_transmitter_window(self)
        contact      = window.contacts_by_address.get(address)
        display_name = contact.nick if contact is not None else address

        refresh_settings_status = partial(window.set_contact_settings_status_if_open, popover)
        window.authenticate_or_confirm_contact_action(popover         = popover,
                                                      action          = 'remove_contact',
                                                      anchor          = popover.remove_contact_button,
                                                      on_authorized   = partial(self._remove_contact_for_address,
                                                                                address,
                                                                                display_name = display_name,
                                                                                on_success   = popover.reject,
                                                                                on_done      = refresh_settings_status,
                                                                                confirm      = False),
                                                      title           = 'Delete contact',
                                                      arrow_alignment = 'right',
                                                      description     = f"Delete contact '{display_name}'.",
                                                      confirm_text    = 'Delete contact')

    def _remove_contact_for_address(self,
                                    address      : str,
                                    display_name : O[str]                = None,
                                    on_success   : O[Callable[[], None]] = None,
                                    on_done      : O[Callable[[], None]] = None,
                                    confirm      : bool                  = True,
                                    ) -> None:
        """Confirm and remove a contact."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            if on_done is not None:
                on_done()
            return
        active_backend = backend

        target = display_name if display_name is not None else address

        def remove_contact() -> None:
            """Remove the contact and refresh local conversation state."""
            try:
                result = active_backend.remove_contact(address)
            except COMPOSER_COMMAND_ERRORS as error:
                window.set_status(str(error))
                if on_done is not None:
                    on_done()
                return

            if window.selected_address == address and window.active_key_exchange_dialog is not None:
                window.clear_embedded_key_exchange(remove_add_placeholder=True)
            window.clear_message_history(address)
            window.refresh_contacts()
            window.set_status(result)
            if on_success is not None:
                on_success()
            if on_done is not None:
                on_done()

        def reject_remove_contact() -> None:
            """Report that contact removal was canceled."""
            window.set_status('Contact deletion canceled.')
            if on_done is not None:
                on_done()

        if confirm:
            show_modeless_question(window,
                                   'Delete contact',
                                   f"Delete contact '{target}'?",
                                   remove_contact,
                                   reject_remove_contact)
        else:
            remove_contact()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Stored Message History                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def export_logs_from_contact_settings(self, popover: ContactSettingsCard, address: str) -> None:
        """Authorize plaintext export of all saved messages for this contact."""
        window = _as_transmitter_window(self)
        if window.backend is None:
            popover.set_status('Transmitter backend is not ready')
            return

        target = self._message_history_target_name(address)
        window.authenticate_or_confirm_contact_action(popover         = popover,
                                                      action          = 'export_logs',
                                                      anchor          = popover.export_logs_button,
                                                      on_authorized   = partial(self._access_message_log, address, 0, True, contact_settings=popover),
                                                      title           = 'Export logs',
                                                      description     = f"Export logs for '{target}' in plaintext.",
                                                      confirm_text    = 'Export logs',
                                                      arrow_alignment = 'center')

    def _process_log_access_command(self, command_name: str, command: str) -> None:
        """Process /history and /export from the GUI composer."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        address = window.selected_address
        if address is None or window.is_special_window_address(address):
            window.set_status('No contact selected')
            return

        msg_to_load = self._parse_log_message_count(command)
        if msg_to_load is None:
            return
        message_count = msg_to_load

        export = command_name == TxCommand.EXPORT
        if export:
            contact = window.contacts_by_address.get(address)
            group   = (window.groups_by_id.get(window.group_id_from_selector(address))
                       if window.is_group_selector(address) else None)
            if contact is not None:
                target = contact.nick
            elif group is not None:
                target = group.name
            else:
                target = 'selected recipient'

            description = f"Export logs for '{target}' in plaintext."
            export_logs = partial(self._access_message_log, address, message_count, export,
                                  notice_anchor=window.conversation_title)

            if backend.settings.ask_password_for_log_access:
                self._authenticate_log_access(export_logs,
                                              anchor          = window.conversation_title,
                                              arrow_alignment = 'left',
                                              description     = description)
            else:
                window.open_action_confirmation(owner           = window,
                                                anchor          = window.conversation_title,
                                                on_confirmed    = export_logs,
                                                title           = 'Export logs',
                                                description     = description,
                                                confirm_text    = 'Export logs',
                                                arrow_edge      = 'top',
                                                arrow_alignment = 'left',
                                                on_rejected     = partial(window.set_status, 'Log file export aborted.'))
            return

        self._authenticate_log_access(partial(self._access_message_log, address, message_count, export,
                                              notice_anchor=window.conversation_title),
                                      anchor          = window.conversation_title,
                                      arrow_alignment = 'left')

    def load_selected_message_history(self) -> None:
        """Open the date picker for the selected conversation's stored messages."""
        window  = _as_transmitter_window(self)
        address = window.selected_address
        if (address is None
                or window.is_special_window_address(address)
                or window.contact_waiting_for_receiver_psk(address)
                or address in self._message_history_requests_in_flight):
            return
        if window.backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        anchor = window.conversation_pane.header.conversation_menu_button
        if self.history_date_picker.is_open_for(anchor):
            self.history_date_picker.close()
            return

        popover = HistoryDatePopover(window, accent_color=window.accent_color)
        uid     = window.message_history_uid(address)
        popover.submitted.connect(partial(self._authenticate_history_date, address, uid))
        self.history_date_picker.open(popover, anchor)

    def _authenticate_history_date(self,
                                   address : str,
                                   uid     : 'WindowUID',
                                   since   : int,
                                   ) -> None:
        """Authorize the date selection for the same profile-scoped conversation."""
        window = _as_transmitter_window(self)
        if window.selected_address != address or window.message_history_uid(address) != uid:
            return
        anchor = window.conversation_pane.header.conversation_menu_button

        def load_selected_date() -> None:
            """Load the selected date only if authorization still targets this conversation."""
            if window.selected_address != address or window.message_history_uid(address) != uid:
                self._message_history_requests_in_flight.discard(address)
                return
            self._access_message_log(address, 0, False, notice_anchor=anchor, since=since)

        self._message_history_requests_in_flight.add(address)
        self._authenticate_log_access(load_selected_date,
                                      anchor          = anchor,
                                      arrow_alignment = 'right',
                                      on_rejected     = partial(self._message_history_requests_in_flight.discard, address))

    def maybe_load_message_history_automatically(self, address: str) -> None:
        """Request stored history after selection when automatic loading is enabled."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if (backend is None
                or window.selected_address != address
                or not backend.settings.load_message_log_automatically
                or window.has_stored_message_history(address)
                or address in self._message_history_requests_in_flight
                or window.is_special_window_address(address)
                or window.contact_waiting_for_receiver_psk(address)):
            return

        self._message_history_requests_in_flight.add(address)
        self._authenticate_log_access(partial(self._access_message_log, address, 0, False),
                                      anchor      = window.conversation_title,
                                      on_rejected = partial(self._message_history_requests_in_flight.discard, address))

    def _access_message_log(self,
                            address          : str,
                            msg_to_load      : int,
                            export           : bool,
                            *,
                            notice_anchor    : O[QWidget]             = None,
                            contact_settings : O[ContactSettingsCard] = None,
                            since            : O[int]                 = None,
                            ) -> None:
        """Load or export a message log after any required confirmations."""
        window     = _as_transmitter_window(self)
        backend    = window.backend
        set_status = window.set_status if contact_settings is None else contact_settings.set_status
        if backend is None:
            self._message_history_requests_in_flight.discard(address)
            set_status('Transmitter backend is not ready')
            return

        try:
            recipient = window.backend_recipient(address)
            if since is None:
                result = backend.access_message_log(recipient, msg_to_load, export)
            else:
                result = backend.access_message_log(recipient, msg_to_load, export, since=since)
        except COMPOSER_COMMAND_ERRORS as error:
            set_status(str(error))
            return
        finally:
            self._message_history_requests_in_flight.discard(address)

        if not result.messages_found and contact_settings is None and window.selected_address == address:
            self._show_message_history_not_found(address, anchor=notice_anchor)

        if export:
            set_status(result.message)
        else:
            window.store_message_history(address, list(result.messages))
            if window.selected_address == address:
                if since is not None:
                    window.close_message_search()
                window.render_message_history(address)
                window.set_status(result.message)

        if since is None and contact_settings is None and window.selected_address == address:
            window.message_input.clear()

    def _parse_log_message_count(self, command: str) -> O[int]:
        """Return optional /history or /export message count."""
        window = _as_transmitter_window(self)
        parts  = command.split()
        if len(parts) < 2:
            return 0

        if len(parts) > 2:
            window.set_status('Error: Expected at most one message count.')
            return None

        try:
            msg_to_load = int(parts[1])
        except ValueError:
            window.set_status('Error: Invalid number of messages.')
            return None

        if msg_to_load < 0 or msg_to_load > 2**64 - 1:
            window.set_status('Error: Invalid number of messages.')
            return None

        return msg_to_load

    def _authenticate_log_access(self,
                                 on_success      : Callable[[], None],
                                 *,
                                 anchor          : O[QWidget]                         = None,
                                 arrow_edge      : Literal['top', 'bottom']           = 'top',
                                 arrow_alignment : Literal['left', 'center', 'right'] = 'center',
                                 description     : str                                = 'Load stored message history.',
                                 on_rejected     : O[Callable[[], None]]              = None,
                                 ) -> None:
        """Authenticate password-protected log access when required."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            if on_rejected is not None:
                on_rejected()
            return

        if not backend.settings.ask_password_for_log_access:
            on_success()
            return

        action_anchor  = anchor or window.send_button
        history_button = window.conversation_pane.header.conversation_menu_button

        def rejected() -> None:
            """Release pending state when authentication is canceled."""
            window.set_status('Authentication aborted.')
            if on_rejected is not None:
                on_rejected()

        window.open_action_authentication(owner            = window,
                                          anchor           = action_anchor,
                                          on_authenticated = on_success,
                                          arrow_edge       = arrow_edge,
                                          arrow_alignment  = arrow_alignment,
                                          description      = description,
                                          blocked_widget   = window.conversation_pane.header.load_history_button if action_anchor is history_button else None,
                                          on_rejected      = rejected)

    def _show_message_history_not_found(self,
                                        address : str,
                                        *,
                                        anchor  : O[QWidget] = None,
                                        ) -> None:
        """Show timed feedback only after an authorized history query is empty."""
        window  = _as_transmitter_window(self)
        current = self._message_history_notice_popover
        if current is not None:
            current.dismiss()

        menu_button   = window.conversation_pane.header.conversation_menu_button
        notice_anchor = anchor or (menu_button if menu_button.isVisible() else window.conversation_title)

        arrow_alignment: Literal['left', 'center', 'right'] = 'center'
        if notice_anchor is window.conversation_title:
            arrow_alignment = 'left'
        elif notice_anchor is menu_button:
            arrow_alignment = 'right'

        target_name = self._message_history_target_name(address)
        popover     = MessageHistoryNotFoundPopover(window, target_name, arrow_alignment=arrow_alignment)

        self._message_history_notice_popover = popover
        self._message_history_notice_address = address
        self._message_history_notice_anchor  = notice_anchor
        popover.finished.connect(partial(self._clear_message_history_notice_popover, popover))
        popover.show()
        window.position_message_history_notice_popover()
        popover.raise_()

    def _message_history_target_name(self, address: str) -> str:
        """Return the selected contact nickname or group name after authorization."""
        window = _as_transmitter_window(self)
        if window.is_group_selector(address):
            group = window.groups_by_id.get(window.group_id_from_selector(address))
            if group is not None:
                return group.name
        contact = window.contacts_by_address.get(address)
        return contact.nick if contact is not None else 'selected conversation'

    def position_message_history_notice_popover(self) -> None:
        """Keep the timed no-history notice attached to its request control."""
        window  = _as_transmitter_window(self)
        popover = self._message_history_notice_popover
        anchor  = self._message_history_notice_anchor
        if popover is None or anchor is None:
            return
        position_action_authentication_popover(window, popover, anchor)

    def _clear_message_history_notice_popover(self,
                                              popover : MessageHistoryNotFoundPopover,
                                              _result : int = 0,
                                              ) -> None:
        """Release a completed timed history notice."""
        window = _as_transmitter_window(self)
        if self._message_history_notice_popover is popover:
            address = self._message_history_notice_address

            self._message_history_notice_popover = None
            self._message_history_notice_anchor  = None
            self._message_history_notice_address = None
            if address is not None and window.selected_address == address:
                window.render_message_history(address, preserve_scroll=True)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Recipient Resolution                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _resolve_msg_recipient(self, selector: str) -> O[str]:
        """Resolve a /msg selector to a contact address or group selector."""
        window   = _as_transmitter_window(self)
        contacts = list(window.contacts_by_address.values())

        # Completed groups carry their internal selector, independent of mutable names.
        if window.is_group_selector(selector):
            if window.group_id_from_selector(selector) in window.groups_by_id:
                return selector
            window.set_status(f"Error: Unknown recipient '{selector}'.")
            return None

        recipient_matches = [contact.address for contact in contacts
                             if contact.address == selector
                             or contact.nick == selector]

        recipient_matches.extend(window.group_selector(group.group_id) for group in window.groups_by_id.values()
                                 if group.group_id == selector
                                 or group.name     == selector)

        if len(recipient_matches) == 1:
            return recipient_matches[0]

        if len(recipient_matches) > 1:
            window.set_status(f"Error: Recipient selector '{selector}' is ambiguous.")
            return None

        prefix_matches = [contact for contact in contacts if contact.address[:5] == selector]
        if len(prefix_matches) == 1:
            return prefix_matches[0].address

        if len(prefix_matches) > 1:
            window.set_status(f"Error: Address prefix '{selector}' matches multiple contacts.")
            return None

        window.set_status(f"Error: Unknown recipient '{selector}'.")
        return None

    def select_contact_address(self, address: str) -> bool:
        """Select the visible contact row for an address."""
        window = _as_transmitter_window(self)
        if window.is_system_log_address(address):
            window.select_system_log()
            return True

        for row in range(window.contacts_widget.count()):
            item = window.contacts_widget.item(row)
            if str(item.data(Qt.ItemDataRole.UserRole)) != address:
                continue

            if window.contacts_widget.currentRow() == row:
                window.select_contact(item, None)
            else:
                window.contacts_widget.setCurrentRow(row)
            return True

        window.set_status(f"Error: Recipient '{address}' is not visible.")
        return False

    def _select_adjacent_contact(self, direction: int) -> None:
        """Select the next or previous contact/group row, excluding System Log."""
        window          = _as_transmitter_window(self)
        selectable_rows = []
        for row in range(window.contacts_widget.count()):
            row_address = str(window.contacts_widget.item(row).data(Qt.ItemDataRole.UserRole))
            if not window.is_special_window_address(row_address):
                selectable_rows.append(row)

        if not selectable_rows:
            return

        current_row = window.contacts_widget.currentRow()
        if current_row not in selectable_rows:
            target_row = selectable_rows[0] if direction > 0 else selectable_rows[-1]
        else:
            current_index = selectable_rows.index(current_row)
            target_row    = selectable_rows[(current_index + direction) % len(selectable_rows)]

        window.contacts_widget.setCurrentRow(target_row)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Conversation Commands                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _clear_conversation(self) -> None:
        """Hide the active GUI conversation without deleting its ephemeral transcript."""
        window = _as_transmitter_window(self)
        if window.is_add_contact_placeholder_address(window.selected_address):
            if window.active_group_dialog is not None:
                window.cancel_embedded_group_form()
                return
            window.clear_embedded_add_contact_form(remove_placeholder=True)
            window.clear_embedded_key_exchange(remove_add_placeholder=True)
            window.set_status('Add address cancelled')
            window.update_conversation_state()
            return

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            backend.clear_conversation()
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return

        window.message_input.clear()
        window.clear_embedded_key_exchange()
        window.contacts_widget.setCurrentRow(-1)
        window.set_status('Conversation cleared')

    def _reset_conversation(self) -> None:
        """Delete the selected contact's rendered GUI transcript."""
        window = _as_transmitter_window(self)
        if window.is_system_log_address(window.selected_address):
            backend = window.backend
            if backend is None:
                window.set_status('Transmitter backend is not ready')
                return

            try:
                backend.reset_system_log()
            except COMPOSER_COMMAND_ERRORS as error:
                window.set_status(str(error))
                return

            window.clear_system_log()
            window.render_system_log()
            window.message_input.clear()
            window.set_status('System Log reset')
            return

        if window.is_add_contact_placeholder_address(window.selected_address):
            if window.active_group_dialog is not None:
                window.cancel_embedded_group_form()
                return
            window.clear_embedded_add_contact_form(remove_placeholder=True)
            window.clear_embedded_key_exchange(remove_add_placeholder=True)
            window.set_status('Add address cancelled')
            window.update_conversation_state()
            return

        current_row = window.contacts_widget.currentRow()
        if current_row < 0:
            return
        current = window.contacts_widget.item(current_row)

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        address = str(current.data(Qt.ItemDataRole.UserRole))
        try:
            backend.reset_conversation(window.backend_recipient(address))
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return

        window.clear_message_history(address)
        window.clear_embedded_key_exchange()
        window.render_message_history(address)
        window.message_input.clear()
        window.set_status('Conversation reset')

    def _message_history_address_for_selector(self, selector: str) -> O[str]:
        """Return the GUI transcript address affected by a log selector."""
        window = _as_transmitter_window(self)
        trimmed_selector = selector.strip()
        if trimmed_selector == '':
            return None

        if window.is_group_selector(trimmed_selector):
            group_id = window.group_id_from_selector(trimmed_selector)
            return trimmed_selector if group_id in window.groups_by_id else None

        contact_matches = [contact.address for contact in window.contacts_by_address.values()
                           if trimmed_selector in (contact.address, contact.nick)]
        if len(contact_matches) == 1:
            return contact_matches[0]

        prefix_matches = [contact.address for contact in window.contacts_by_address.values()
                          if contact.address.startswith(trimmed_selector)]
        if len(prefix_matches) == 1:
            return prefix_matches[0]

        group_matches = [window.group_selector(group.group_id) for group in window.groups_by_id.values()
                         if trimmed_selector in (group.group_id, group.name)]
        if len(group_matches) == 1:
            return group_matches[0]

        return None

    def _process_nick_command(self, command: str) -> None:
        """Process /nick from the GUI composer."""
        window = _as_transmitter_window(self)
        _command, _separator, name = command.partition(' ')
        name = name.strip()
        if not name:
            window.set_status('Error: No name specified.')
            return

        selected_address = window.selected_address
        if selected_address is not None and window.is_group_selector(selected_address):
            group_id = window.group_id_from_selector(selected_address)
            group    = window.groups_by_id.get(group_id)
            if (group is not None
                    and name != group.name
                    and window.group_action_requires_authentication('change_name')):
                window.open_action_authentication(owner            = window,
                                                  anchor           = window.conversation_title,
                                                  on_authenticated = partial(self._finish_group_nick_command, selected_address, name),
                                                  arrow_edge       = 'top',
                                                  arrow_alignment  = 'left',
                                                  changes          = (SettingChangePreview(name='Group name', previous=group.name, new=name),),
                                                  on_rejected      = partial(window.set_status, 'Group name change authentication canceled.'))
                return
            renamed = self._rename_selected_group(name)
        else:
            contact = window.contacts_by_address.get(selected_address or '')
            backend = window.backend
            requires_authentication = (
                True if backend is None else backend.settings.auth_contact_nickname)
            if contact is not None and name != contact.nick and requires_authentication:
                window.open_action_authentication(owner            = window,
                                                  anchor           = window.conversation_title,
                                                  on_authenticated = partial(self._finish_contact_nick_command, contact.address, name),
                                                  arrow_edge       = 'top',
                                                  arrow_alignment  = 'left',
                                                  changes          = (SettingChangePreview(name='Nickname', previous=contact.nick, new=name),),
                                                  on_rejected      = partial(window.set_status, 'Nickname change authentication canceled.'))
                return
            renamed = self._rename_selected_contact(name)

        if renamed:
            window.message_input.clear()

    def _finish_contact_nick_command(self, address: str, name: str) -> None:
        """Complete an authenticated contact nickname command."""
        window = _as_transmitter_window(self)
        if window.selected_address != address:
            return
        if self._rename_selected_contact(name):
            window.message_input.clear()

    def _finish_group_nick_command(self, address: str, name: str) -> None:
        """Complete an authenticated group-name command."""
        window = _as_transmitter_window(self)
        if window.selected_address != address:
            return
        if self._rename_selected_group(name):
            window.message_input.clear()

    def _rename_selected_group(self, name: str) -> bool:
        """Rename the selected group locally and on Receiver."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return False

        address = window.selected_address
        if address is None or not window.is_group_selector(address):
            window.set_status('No group selected')
            return False

        group_id = window.group_id_from_selector(address)
        try:
            updated_group = backend.change_group_name(group_id, name)
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return False

        window.refresh_contacts(select_address=address, emit_selection=False)
        window.render_selected_group(updated_group)
        window.set_status(f"Renamed group to '{updated_group.name}'")
        return True

    def _rename_selected_contact(self, nick: str) -> bool:
        """Rename the selected contact locally and on Receiver."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return False

        address = window.selected_address
        if (address is None
                or window.is_special_window_address(address)
                or window.is_group_selector(address)):
            window.set_status('No contact selected')
            return False

        try:
            updated_contact = backend.change_contact_nick(address, nick)
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return False

        window.apply_contact_display(updated_contact)
        window.set_status(f"Nick changed to {updated_contact.nick}")
        return True

    def save_contact_details(self,
                             dialog  : ContactSettingsCard,
                             address : str,
                             ) -> bool:
        """Save contact settings from the settings popover."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return False

        if window.is_special_window_address(address):
            window.set_status('No contact selected')
            return False

        try:
            updated_contact = backend.change_contact_details(address,
                                                             dialog.nick,
                                                             log_messages              = dialog.log_messages,
                                                             file_reception            = dialog.file_reception,
                                                             notifications             = dialog.notifications,
                                                             show_message_preview      = dialog.show_message_preview,
                                                             respect_whisper_msg       = dialog.respect_whisper_msg,
                                                             respect_self_destruct_msg = dialog.respect_self_destruct_msg,
                                                             respect_msg_del_req       = dialog.respect_msg_del_req,
                                                             self_destruct_msg_timer   = dialog.self_destruct_msg_timer)
            if dialog.is_blocked != updated_contact.is_blocked:
                updated_contact = backend.set_contact_blocked(address, dialog.is_blocked)
        except COMPOSER_COMMAND_ERRORS as error:
            window.set_status(str(error))
            return False

        window.apply_contact_display(updated_contact)
        window.set_status('Contact settings updated')
        return True
