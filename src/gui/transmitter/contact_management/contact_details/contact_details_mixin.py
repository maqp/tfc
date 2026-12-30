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
from functools import partial
from typing import cast, Literal, Optional as O, TYPE_CHECKING, TypeAlias

from PySide6.QtCore import QPoint, QTimer
from PySide6.QtWidgets import QWidget

from src.common.exceptions import SoftError, ValidationError
from src.gui.common.widgets.dialogs import show_modeless_question
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import ContactSettingsCard
from src.gui.transmitter.group_management.group_details_dialog import GroupDetailDialog
from src.gui.transmitter.settings.settings_models import SettingChangePreview

if TYPE_CHECKING:
    from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


ContactAction : TypeAlias = Literal['start_new_key_exchange', 'export_logs', 'remove_logs', 'remove_contact',
                                   'change_address', 'copy_address', 'block_contact']
GroupAction   : TypeAlias = Literal['change_name', 'change_members', 'remove_group']


def _as_transmitter_window(mixin: 'ContactDetailsMixin') -> 'TransmitterMainWindow':
    """Narrow the contact-details mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


class ContactDetailsMixin:
    """Contact settings, group details, and recipient removal workflows."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Initialize the active contact card and group details popover."""
        super().__init__()
        self._contact_settings_card : O[ContactSettingsCard] = None
        self._group_details_popover : O[GroupDetailDialog]   = None

    def open_contact_details(self) -> None:
        """Open settings/details for the selected recipient."""
        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if selected_address is None:
            return

        if window.is_group_selector(selected_address):
            self._open_group_details(selected_address)
            return

        if window.is_special_window_address(selected_address):
            return

        self._open_contact_settings(selected_address)

    def set_contact_blocked(self, address: str, is_blocked: bool) -> None:
        """Authenticate a context-menu blocking change before applying it."""
        window = _as_transmitter_window(self)
        if window.backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        contact = window.contacts_by_address.get(address)
        if contact is None:
            window.set_status('Contact no longer exists.')
            return

        if self.contact_action_requires_authentication('block_contact'):
            window.conversation_pane.composer.close_emoji_picker()
            window.open_action_authentication(
                owner            = window,
                anchor           = window.conversation_title,
                on_authenticated = partial(self._apply_contact_blocked, address, is_blocked),
                arrow_edge       = 'top',
                arrow_alignment  = 'left',
                changes          = (SettingChangePreview(name     = 'Block contact',
                                                         previous = 'On' if contact.is_blocked else 'Off',
                                                         new      = 'On' if is_blocked else 'Off'),),
                on_rejected      = partial(window.set_status, 'Contact blocking authentication canceled.'))
            return

        self._apply_contact_blocked(address, is_blocked)

    def _apply_contact_blocked(self, address: str, is_blocked: bool) -> None:
        """Apply a blocking request and render only the confirmed backend state."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        popover = self._contact_settings_card
        if popover is not None and popover.contact_address != address:
            popover = None

        try:
            if backend is None:
                raise RuntimeError('Transmitter backend is not ready')
            contact = backend.set_contact_blocked(address, is_blocked)
        except (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            if popover is not None:
                popover.set_contact_blocked(window.contacts_by_address[address].is_blocked)
                popover.set_status(str(error))
            window.set_status(str(error))
            return

        window.apply_contact_display(contact)
        if popover is not None:
            popover.set_contact_blocked(contact.is_blocked)
            popover.set_status('')

        window.set_status('Contact is blocked' if contact.is_blocked else 'Contact is unblocked')

    def _open_group_details(self, group_selector: str) -> None:
        """Open the selected group's editable details popover."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        group_id = window.group_id_from_selector(group_selector)
        group    = window.groups_by_id[group_id]

        current_popover = self._group_details_popover
        if current_popover is not None:
            if current_popover.group_id == group_id:
                self.position_group_details_popover()
                current_popover.focus_name()
                return

            current_popover.close()

        self.close_contact_settings_card()

        popover = GroupDetailDialog(window, backend, group, window.accent_color)
        self._group_details_popover = popover
        popover.remove_requested.connect(partial(self._remove_group, popover))
        popover.save_requested.connect(partial(self._save_group_settings, popover))
        popover.accepted.connect(partial(self._group_details_saved, popover))
        popover.finished.connect(partial(self._clear_group_details_popover, popover))

        self.position_group_details_popover()
        QTimer.singleShot(0, popover, popover.focus_name)

    def _open_contact_settings(self, address: str) -> None:
        """Open the selected contact's editable settings card."""
        window  = _as_transmitter_window(self)
        contact = window.contacts_by_address[address]
        if self._group_details_popover is not None:
            self._group_details_popover.close()

        if self._contact_settings_card is not None:
            if self._contact_settings_card.contact_address == contact.address:
                self._show_contact_settings_card()
                self._contact_settings_card.focus_nick()
                return
            self._contact_settings_card.close()

        popover = ContactSettingsCard(window, contact, window.accent_color)
        self._contact_settings_card = popover
        popover.start_new_key_exchange_requested.connect(partial(window.start_new_key_exchange_from_contact_settings, popover))
        popover.export_logs_requested           .connect(partial(window.export_logs_from_contact_settings,            popover))
        popover.remove_logs_requested           .connect(partial(window.remove_logs_from_contact_settings,            popover))
        popover.remove_contact_requested        .connect(partial(window.remove_contact_from_contact_settings,         popover))
        popover.change_address_requested        .connect(partial(self.change_address_from_contact_settings,           popover))
        popover.copy_address_requested          .connect(partial(self.copy_address_from_contact_settings,             popover))
        popover.save_requested                  .connect(partial(self._save_contact_settings,                         popover, contact.address))
        popover.finished                        .connect(partial(self._clear_contact_settings_card,                   popover))

        self._show_contact_settings_card()
        QTimer.singleShot(0, popover, popover.focus_nick)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def active_contact_settings_card(self) -> O[ContactSettingsCard]:
        """Return the active contact settings card for conversation rendering."""
        return self._contact_settings_card

    def _show_contact_settings_card(self) -> None:
        """Keep the active settings card mounted in the conversation pane."""
        window = _as_transmitter_window(self)
        if self._contact_settings_card is not None:
            window.conversation_pane.embedded_workflow_host.show_workflow(self._contact_settings_card)
            window.update_conversation_state()

    def position_group_details_popover(self) -> None:
        """Place group details under the title and fit it in the remaining height."""
        window  = _as_transmitter_window(self)
        popover = self._group_details_popover
        if popover is None:
            return

        popover.adjustSize()
        overlay_width    = popover.width()
        anchor_tip       = self.contact_settings_anchor_tip()
        available_height = max(1, window.height() - anchor_tip.y() - 8)
        overlay_height   = min(popover.PREFERRED_HEIGHT, available_height)

        x = anchor_tip.x() - popover.ARROW_MARGIN
        x = max(8, min(x, window.width() - overlay_width - 8))
        y = max(8, anchor_tip.y())

        popover.resize(overlay_width, overlay_height)
        popover.set_arrow_tip_x(anchor_tip.x() - x)
        popover.move(x, y)
        popover.show()
        popover.raise_()

    def contact_settings_anchor_tip(self) -> QPoint:
        """Return the bottom-center point of the first visible title character."""
        window      = _as_transmitter_window(self)
        title       = window.conversation_title
        title_text  = title.text()
        contents    = title.contentsRect()
        first_index = next((index for index, char in enumerate(title_text) if not char.isspace()), 0)
        first_char  = title_text[first_index:first_index + 1]
        metrics     = title.fontMetrics()

        first_char_center = metrics.horizontalAdvance(title_text[:first_index])
        first_char_center += max(1, metrics.horizontalAdvance(first_char)) // 2

        local_tip = QPoint(contents.left() + first_char_center, contents.bottom() + 1)
        return QPoint(window.mapFromGlobal(title.mapToGlobal(local_tip)))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def close_contact_settings_card(self) -> None:
        """Close the active contact settings card or group details popover."""
        if self._contact_settings_card is not None:
            self._contact_settings_card.reject()

        if self._group_details_popover is not None:
            self._group_details_popover.reject()

    def _clear_contact_settings_card(self,
                                     popover : ContactSettingsCard,
                                     _result : int = 0,
                                     ) -> None:
        """Remove the finished contact settings card and restore the conversation."""
        window = _as_transmitter_window(self)
        window.dismiss_action_authentication_for_owner(popover)
        window.dismiss_key_exchange_method_for_owner(popover)
        if self._contact_settings_card is popover:
            self._contact_settings_card = None
            window.conversation_pane.embedded_workflow_host.remove_workflow(popover)
            popover.deleteLater()
            window.update_conversation_state()

    def _clear_group_details_popover(self,
                                     popover : GroupDetailDialog,
                                     _result : int = 0,
                                     ) -> None:
        """Release the group details popover reference once it closes."""
        window = _as_transmitter_window(self)
        window.dismiss_action_authentication_for_owner(popover)
        if self._group_details_popover is popover:
            self._group_details_popover = None

    def set_contact_settings_status_if_open(self, popover: ContactSettingsCard) -> None:
        """Mirror page-level operation status into the active contact settings card."""
        window = _as_transmitter_window(self)
        if self._contact_settings_card is popover:
            popover.set_status(window.status_text)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _save_contact_settings(self, popover: ContactSettingsCard, address: str) -> None:
        """Authenticate protected contact settings before saving."""
        window            = _as_transmitter_window(self)
        protected_changes = popover.protected_setting_changes()
        if self._contact_changes_require_authentication(protected_changes):
            window.open_action_authentication(owner            = window,
                                              anchor           = popover.save_button,
                                              on_authenticated = partial(self._apply_contact_settings, popover, address),
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'right',
                                              changes          = protected_changes,
                                              background       = popover.AUTHENTICATION_BACKGROUND,
                                              blocked_widget   = popover,
                                              on_rejected      = partial(popover.set_status, 'Authentication canceled.'),)
            return

        self._apply_contact_settings(popover, address)

    def _contact_changes_require_authentication(self,
                                                changes : tuple[SettingChangePreview, ...],
                                                ) -> bool:
        """Return whether any changed contact setting has password protection."""
        window = _as_transmitter_window(self)
        if not changes:
            return False
        backend = window.backend
        if backend is None:
            return True

        settings = backend.settings
        for change in changes:
            match change.name:
                case ('Message logging'
                      | 'Respect whisper messages'
                      | 'Respect self-destructing messages'
                      | 'Respect message-deletion requests'):
                    policy = settings.auth_contact_message_logging
                case 'Self-destructing messages': policy = settings.auth_self_destruct_msg_timer
                case 'File reception':            policy = settings.auth_contact_file_reception
                case 'Unread messages counter':   policy = settings.auth_contact_notifications
                case 'Message preview':           policy = settings.auth_contact_message_preview
                case 'Nickname':                  policy = settings.auth_contact_nickname
                case 'Block contact':             policy = settings.auth_block_contact
                case _:                           continue

            if policy:
                return True

        return False

    def _apply_contact_settings(self, popover: ContactSettingsCard, address: str) -> None:
        """Save contact settings and close the card only on success."""
        window = _as_transmitter_window(self)
        if window.save_contact_details(popover, address):
            popover.accept()
            return

        popover.set_status(window.status_text)

    def contact_action_requires_authentication(self, action: ContactAction) -> bool:
        """Return the stored password policy for one contact action."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            return True

        settings = backend.settings
        if action == 'change_address':         return bool(settings.auth_contact_address)
        if action == 'copy_address':           return bool(settings.auth_copy_contact_address)
        if action == 'block_contact':          return bool(settings.auth_block_contact)
        if action == 'start_new_key_exchange': return bool(settings.auth_start_key_exchange)
        if action == 'export_logs':            return bool(settings.ask_password_for_log_access)
        if action == 'remove_logs':            return bool(settings.auth_remove_logs)
        return bool(settings.auth_remove_contact)

    def copy_address_from_contact_settings(self,
                                           popover : ContactSettingsCard,
                                           address : str,
                                           ) -> None:
        """Authenticate if required before copying the contact's address."""
        window = _as_transmitter_window(self)
        if popover.contact_address != address:
            return

        if self.contact_action_requires_authentication('copy_address'):
            window.open_action_authentication(
                owner            = window,
                anchor           = popover.copy_address_button,
                on_authenticated = popover.copy_contact_address,
                arrow_edge       = 'bottom',
                arrow_alignment  = 'right',
                description      = "Copy this contact's address to the clipboard.",
                background       = popover.AUTHENTICATION_BACKGROUND,
                blocked_widget   = popover,
                on_rejected      = partial(popover.set_status, 'Address copy authentication canceled.'))
            return

        popover.copy_contact_address()

    def change_address_from_contact_settings(self,
                                             popover : ContactSettingsCard,
                                             address : str,
                                             ) -> None:
        """Authenticate if required before opening replacement-account entry."""
        window    = _as_transmitter_window(self)
        open_view = partial(window.open_contact_address_change, address)
        if self.contact_action_requires_authentication('change_address'):
            window.open_action_authentication(
                owner            = window,
                anchor           = popover.change_address_button,
                on_authenticated = open_view,
                arrow_edge       = 'bottom',
                arrow_alignment  = 'center',
                description      = 'Enter a replacement address for this contact.',
                background       = popover.AUTHENTICATION_BACKGROUND,
                blocked_widget   = popover,
                on_rejected      = partial(popover.set_status, 'Address change authentication canceled.'),
            )
            return
        open_view()

    def authenticate_or_confirm_contact_action(self,
                                               *,
                                               popover        : ContactSettingsCard,
                                               action         : ContactAction,
                                               anchor         : QWidget,
                                               on_authorized  : Callable[[], None],
                                               title          : str,
                                               description    : str,
                                               confirm_text   : str,
                                               arrow_alignment: Literal['left', 'center', 'right'],
                                               ) -> None:
        """Use password authentication or its two-button confirmation fallback."""
        window = _as_transmitter_window(self)
        if self.contact_action_requires_authentication(action):
            window.open_action_authentication(
                owner            = window,
                anchor           = anchor,
                on_authenticated = on_authorized,
                arrow_edge       = 'bottom',
                arrow_alignment  = arrow_alignment,
                description      = description,
                background       = popover.AUTHENTICATION_BACKGROUND,
                blocked_widget   = popover,
                on_rejected      = partial(popover.set_status, 'Action canceled.'),
            )
            return

        window.open_action_confirmation(
            owner           = window,
            anchor          = anchor,
            on_confirmed    = on_authorized,
            title           = title,
            confirm_text    = confirm_text,
            arrow_edge      = 'bottom',
            arrow_alignment = arrow_alignment,
            description     = description,
            background      = popover.AUTHENTICATION_BACKGROUND,
            blocked_widget  = popover,
            on_rejected     = partial(popover.set_status, 'Action canceled.'),
        )

    def _group_details_saved(self, dialog: GroupDetailDialog) -> None:
        """Refresh the recipient list after group-membership changes."""
        group = dialog.updated_group
        if group is None:
            return

        window = _as_transmitter_window(self)
        window.refresh_contacts(select_address=window.group_selector(group.group_id))
        window.set_status(f"Updated group '{group.name}'")

    def _save_group_settings(self, dialog: GroupDetailDialog) -> None:
        """Authenticate protected group-detail changes before saving."""
        window  = _as_transmitter_window(self)
        changes = dialog.protected_setting_changes()
        if self._group_changes_require_authentication(changes):
            window.open_action_authentication(
                owner            = dialog,
                anchor           = dialog.save_button,
                on_authenticated = partial(self._apply_group_settings, dialog),
                arrow_edge       = 'top',
                arrow_alignment  = 'right',
                changes          = changes,
                background       = dialog.AUTHENTICATION_BACKGROUND,
                blocked_widget   = dialog.content,
                on_rejected      = partial(dialog.set_status, 'Authentication canceled.'),
            )
            return

        self._apply_group_settings(dialog)

    def _group_changes_require_authentication(self,
                                              changes : tuple[SettingChangePreview, ...],
                                              ) -> bool:
        """Return whether any changed group setting has password protection."""
        window = _as_transmitter_window(self)
        if not changes:
            return False
        backend = window.backend
        if backend is None:
            return True

        settings     = backend.settings
        change_names = {change.name for change in changes}

        return (
              ('Group name'               in change_names                 and bool(settings.auth_group_name))
            or (bool({'Members added', 'Members removed'} & change_names) and bool(settings.auth_group_members))
            or ('Message logging'         in change_names                 and bool(settings.auth_contact_message_logging))
            or ('Unread messages counter' in change_names                 and bool(settings.auth_contact_notifications))
            or ('Message preview'         in change_names                 and bool(settings.auth_contact_message_preview))
        )

    @staticmethod
    def _apply_group_settings(dialog: GroupDetailDialog) -> None:
        """Apply group settings after any required authentication."""
        dialog.apply_changes()

    def group_action_requires_authentication(self, action: GroupAction) -> bool:
        """Return the stored password policy for one structural group action."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            return True

        settings = backend.settings
        if action == 'change_name':
            return bool(settings.auth_group_name)
        if action == 'change_members':
            return bool(settings.auth_group_members)
        return bool(settings.auth_remove_group)

    def _remove_group(self, dialog: GroupDetailDialog, group_id: str) -> None:
        """Authenticate or confirm group removal from the details dialog."""
        window = _as_transmitter_window(self)
        group  = window.groups_by_id.get(group_id)
        target = group.name if group is not None else group_id

        remove_group = partial(self.remove_group_for_id,
                               group_id,
                               display_name = target,
                               on_success   = dialog.reject,
                               confirm      = False)

        if self.group_action_requires_authentication('remove_group'):
            window.open_action_authentication(owner            = dialog,
                                              anchor           = dialog.remove_button,
                                              on_authenticated = remove_group,
                                              description      = f"Delete group '{target}'.",
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'right',
                                              background       = dialog.AUTHENTICATION_BACKGROUND,
                                              blocked_widget   = dialog.content,
                                              on_rejected      = partial(dialog.set_status, 'Group deletion canceled.'))
            return

        confirmation = window.open_action_confirmation(owner           = dialog,
                                                       anchor          = dialog.remove_button,
                                                       on_confirmed    = remove_group,
                                                       title           = 'Delete group?',
                                                       confirm_text    = 'Delete group',
                                                       description     = f"Delete group '{target}'.",
                                                       arrow_edge      = 'top',
                                                       arrow_alignment = 'right',
                                                       background      = dialog.AUTHENTICATION_BACKGROUND,
                                                       blocked_widget  = dialog.content,
                                                       on_rejected     = partial(dialog.set_status, 'Group deletion canceled.'))

        confirmation.confirm_button.setProperty('role', 'neutralAction')
        confirmation.confirm_button.setProperty('variant', 'danger')
        confirmation.confirm_button.style().unpolish(confirmation.confirm_button)
        confirmation.confirm_button.style().polish(confirmation.confirm_button)
        confirmation.confirm_button.update()

    def remove_group_for_id(self,
                             group_id     : str,
                             display_name : O[str]                = None,
                             on_success   : O[Callable[[], None]] = None,
                             on_done      : O[Callable[[], None]] = None,
                             confirm      : bool                  = True,
                             ) -> None:
        """Confirm and remove a group."""
        window           = _as_transmitter_window(self)
        optional_backend = window.backend
        if optional_backend is None:
            window.set_status('Transmitter backend is not ready')
            if on_done is not None:
                on_done()
            return
        backend: 'TransmitterBackend' = optional_backend

        group = window.groups_by_id.get(group_id)
        if group is None:
            window.set_status(f"Error: Unknown group '{group_id}'.")
            if on_done is not None:
                on_done()
            return

        selector = window.group_selector(group_id)
        target   = display_name if display_name is not None else group.name

        def remove_group() -> None:
            """Remove the group and clear matching transcript state."""
            try:
                result = backend.remove_group(group_id)
            except (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
                window.set_status(str(error))
                if on_done is not None:
                    on_done()
                return

            window.clear_message_history(selector)
            window.refresh_contacts()
            window.set_status(result)
            if on_success is not None:
                on_success()
            if on_done is not None:
                on_done()

        def reject_remove_group() -> None:
            """Report that group removal was canceled."""
            window.set_status('Group deletion canceled.')
            if on_done is not None:
                on_done()

        if confirm:
            show_modeless_question(window,
                                   'Delete group',
                                   f"Delete group '{target}'?",
                                   remove_group,
                                   reject_remove_group)
        else:
            remove_group()
