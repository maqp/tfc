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

from __future__ import annotations

from datetime import datetime
from functools import partial
from pathlib import Path
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QFileDialog, QMenu

from src.backend.transmitter.commands.management.manage_logs import MessageHistoryDisplay
from src.backend.transmitter.queue_packet.outbound_delivery import TrafficMaskedFilePreparation
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength, PayloadType, TxCommand
from src.gui.common.widgets.dialogs import show_modeless_dialog
from src.gui.transmitter.statics import PSK_IMPORT_PENDING_PLACEHOLDER, SEND_BUTTON_FLASH_MS
from src.gui.transmitter.traffic_masking.traffic_masking_popovers import TrafficMaskedFileConfirmationPopover

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


COMPOSER_ACTION_ERRORS = (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError)


def _as_transmitter_window(mixin: ComposerActionsMixin) -> TransmitterMainWindow:
    """Narrow the composer-action mixin to its concrete Transmitter host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


class ComposerActionsMixin:
    """Composer send, file-queue, and send-button workflows."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Send Menu and Message Routing                     │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Initialize message editing, send feedback, and send popovers."""
        super().__init__()

        self._editing_message   : O[MessageHistoryDisplay] = None
        self._editing_address   : O[str]                   = None
        self._draft_before_edit : str                      = ''

        self._draft_before_edit_is_forwarded = False

        self._send_context_menu                        : O[QMenu]                                = None
        self._traffic_masked_file_confirmation_popover : O[TrafficMaskedFileConfirmationPopover] = None
        self._send_flash_timer                         : QTimer                                  = QTimer(_as_transmitter_window(self))
        self._send_flash_timer.setSingleShot(True)
        self._send_flash_timer.setInterval(SEND_BUTTON_FLASH_MS)
        self._send_flash_timer.timeout.connect(self._clear_send_button_flash)

    def _open_send_context_menu(self, position: object) -> None:
        """Show send-button actions."""
        window = _as_transmitter_window(self)
        menu_position = cast(QPoint, position)
        if self._send_context_menu is not None:
            self._send_context_menu.close()
        menu = QMenu(window)
        self._send_context_menu = menu
        whisper_action = menu.addAction('Whisper')
        whisper_action.setToolTip(
            "[Alt+Enter] Send whisper-message that won't be logged. (Recipient may still take a screenshot.)")

        whisper_action.triggered.connect(partial(self._send_message, whisper=True))
        if window.scheduled_messages.can_schedule_draft():
            menu.addAction('Schedule', window.scheduled_messages.open_schedule)

        menu.setToolTipsVisible(True)
        window.apply_popup_menu_theme(menu)
        menu.aboutToHide.connect(partial(self._clear_send_context_menu, menu))
        menu.popup(window.send_button.mapToGlobal(menu_position))

    def _clear_send_context_menu(self, menu: QMenu) -> None:
        """Release the composer context menu after Qt hides it."""
        if self._send_context_menu is menu:
            self._send_context_menu = None

    def _send_message(self, *, whisper: bool = False) -> None:
        """Queue the typed message and append it to the GUI transcript."""
        window   = _as_transmitter_window(self)
        raw_text = window.message_input.toPlainText()
        if len(raw_text) > FieldLength.MESSAGE_MAX_LEN:
            window.set_status(f'Error: Message drafts must be at most {FieldLength.MESSAGE_MAX_LEN:,} characters.')
            return

        if self.is_editing_message:
            self.submit_message_edit()
            return
        if window.message_input.is_forwarding_message:
            window.queue_message_text(raw_text, whisper=whisper)
            return

        if raw_text == '  ':
            window.process_double_space_action()
            return

        text = self._process_command_aliases(raw_text)

        if text.startswith('/'):
            window.process_composer_command(text)
            return

        window.queue_message_text(text, whisper=whisper)

    def queue_message_text(self, text: str, *, whisper: bool = False) -> None:
        """Queue a message text directly without slash-command parsing."""
        window = _as_transmitter_window(self)
        if not text.strip():
            return

        if window.is_special_window_address(window.selected_address):
            window.set_status('Select a contact or group before sending a message.')
            return

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        current_row = window.contacts_widget.currentRow()
        if current_row < 0:
            return
        current = window.contacts_widget.item(current_row)

        address = str(current.data(Qt.ItemDataRole.UserRole))
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            window.update_conversation_state()
            return

        recipient = window.backend_recipient(address)
        if not window.traffic_masking_allows_write_to_recipient(recipient):
            return

        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key
        draft           = window.message_input.toPlainText()

        recipient_name = address
        if window.is_group_selector(address):
            group = window.groups_by_id.get(window.group_id_from_selector(address))
            if group is not None:
                recipient_name = group.name
        else:
            contact = window.contact_for_address(address)
            if contact is not None:
                recipient_name = contact.nick

        send_message = partial(self._send_authorized_message, profile_pub_key, address, text, whisper, draft)
        if backend.settings.auth_send_message:
            action = 'Send a Whisper' if whisper else 'Send a message'
            window.open_action_authentication(owner            = window,
                                              anchor           = window.send_button,
                                              on_authenticated = send_message,
                                              arrow_edge       = 'bottom',
                                              arrow_alignment  = 'right',
                                              description      = f'{action} to {recipient_name}.',
                                              blocked_widget   = window.message_input,
                                              on_rejected      = partial(window.set_status, 'Message sending canceled.'))
            return

        send_message()

    def _send_authorized_message(self,
                                 profile_pub_key : OnionPublicKeyProfile,
                                 address         : str,
                                 text            : str,
                                 whisper         : bool,
                                 draft           : str,
                                 ) -> None:
        """Queue captured message content only within its original sending profile."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
            window.set_status('Message sending canceled: the active profile changed.')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            window.update_conversation_state()
            return
        recipient = window.backend_recipient(address)
        if not window.traffic_masking_allows_write_to_recipient(recipient):
            return

        # Queue through the backend first; only confirmed requests enter GUI history.
        try:
            message_display = backend.send_message(recipient, text, whisper=whisper)
        except COMPOSER_ACTION_ERRORS as error:
            window.set_status(str(error))
            window.update_conversation_state()
            return

        window.append_message_history(address,
                                      MessageHistoryDisplay(timestamp       = datetime.now(),
                                                            sender          = 'You (whisper)' if whisper else 'You',
                                                            content         = text,
                                                            whisper         = whisper,
                                                            cancel_batch_id = message_display.cancel_batch_id,
                                                            cancel_kind     = PayloadType.MESSAGE,
                                                            is_from_user    = True,
                                                            delete_at       = message_display.delete_at,
                                                            message_id      = message_display.message_id))
        self._flash_send_button()
        if window.selected_address == address and window.message_input.toPlainText() == draft:
            window.message_input.clear()
        window.set_status('Whisper queued' if whisper else 'Message queued')

    @property
    def is_editing_message(self) -> bool:
        """Return whether the composer currently holds a sent message to edit."""
        return self._editing_message is not None

    def delete_sent_message(self, message_id: bytes) -> None:
        """Queue deletion before removing the sent message from the transcript."""
        window  = _as_transmitter_window(self)
        address = window.selected_address
        backend = window.backend
        if address is None or backend is None or not window.selected_contact_ready:
            return
        original = window.sent_message(address, message_id)
        if original is None:
            window.set_status('This message is no longer available for deletion.')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            return
        recipient = window.backend_recipient(address)
        if not window.traffic_masking_allows_write_to_recipient(recipient):
            return
        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key
        delete_message  = partial(self._delete_authorized_message, profile_pub_key, address, message_id)
        if backend.settings.auth_delete_message:
            window.open_action_authentication(owner            = window,
                                              anchor           = window.conversation_title,
                                              on_authenticated = delete_message,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'left',
                                              description      = 'Delete the selected sent message.',
                                              on_rejected      = partial(window.set_status, 'Message deletion canceled.'))
            return

        delete_message()

    def _delete_authorized_message(self,
                                   profile_pub_key : OnionPublicKeyProfile,
                                   address         : str,
                                   message_id      : bytes,
                                   ) -> None:
        """Delete the captured sent message after rechecking its current availability."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            return
        if backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
            window.set_status('Message deletion canceled: the active profile changed.')
            return
        original = window.sent_message(address, message_id)
        if original is None:
            window.set_status('This message is no longer available for deletion.')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            return
        recipient = window.backend_recipient(address)
        if not window.traffic_masking_allows_write_to_recipient(recipient):
            return
        try:
            backend.delete_message(recipient, original)
        except COMPOSER_ACTION_ERRORS as error:
            window.set_status(str(error))
            return
        if self._editing_message is not None and self._editing_message.message_id == message_id:
            self.cancel_message_edit()
        window.remove_sent_message(address, message_id)
        window.set_status('Message deletion queued')

    def begin_message_edit(self, message_id: bytes) -> None:
        """Load a sent message into the composer and retain the unsent draft."""
        window  = _as_transmitter_window(self)
        address = window.selected_address
        if address is None or len(message_id) != FieldLength.MESSAGE_ID:
            return
        original = window.sent_message(address, message_id)
        if original is None:
            window.set_status('This message is no longer available for editing.')
            return
        if not self.is_editing_message:
            self._draft_before_edit = window.message_input.toPlainText()

            self._draft_before_edit_is_forwarded = window.message_input.is_forwarding_message

        self._editing_message = original
        self._editing_address = address

        window.message_input.setPlainText(original.content)
        window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        window.update_conversation_state()
        window.message_input.setFocus()

    def cancel_message_edit(self) -> None:
        """Leave editing and restore the draft that preceded it."""
        if not self.is_editing_message:
            return
        window = _as_transmitter_window(self)
        window.dismiss_action_authentication_for_owner(window.conversation_pane.composer.submit_edit_button)
        draft = self._draft_before_edit

        draft_is_forwarded = self._draft_before_edit_is_forwarded

        self._editing_message   = None
        self._editing_address   = None
        self._draft_before_edit = ''

        self._draft_before_edit_is_forwarded = False

        window.conversation_pane.composer.set_editing_message(False)
        if draft_is_forwarded:
            window.message_input.set_forwarded_text(draft)
            window.update_message_completion_context(window.message_input.toPlainText())
        else:
            window.message_input.setPlainText(draft)
            window.message_input.moveCursor(QTextCursor.MoveOperation.End)
        window.set_message_input_placeholder('Message')
        window.file_button.setEnabled(window.send_button.isEnabled())

    def cancel_expired_message_edit(self) -> None:
        """Close the editor when its original message has expired."""
        original = self._editing_message
        if original is not None and original.delete_at and original.delete_at <= int(datetime.now().timestamp()):
            self.cancel_message_edit()
            _as_transmitter_window(self).set_status('The message being edited has expired.')

    def submit_message_edit(self) -> None:
        """Queue the edited text before replacing its original transcript row."""
        window  = _as_transmitter_window(self)
        address = self._editing_address
        editing = self._editing_message
        if editing is None:
            return
        if address != window.selected_address:
            self.cancel_message_edit()
            return
        if address is None:
            return
        original = window.sent_message(address, editing.message_id)
        if original is None:
            self.cancel_message_edit()
            window.set_status('This message is no longer available for editing.')
            return
        backend = window.backend
        text    = window.message_input.toPlainText()
        if len(text) > FieldLength.MESSAGE_MAX_LEN:
            window.set_status(f'Error: Message drafts must be at most {FieldLength.MESSAGE_MAX_LEN:,} characters.')
            return

        if backend is None or not text.strip() or not window.selected_contact_ready:
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            return
        recipient = window.backend_recipient(address)
        if not window.traffic_masking_allows_write_to_recipient(recipient):
            return
        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key
        send_edit       = partial(self._send_authorized_message_edit, profile_pub_key, address, original.message_id, text)
        if backend.settings.auth_edit_message:
            window.open_action_authentication(
                owner            = window,
                anchor           = window.conversation_pane.composer.submit_edit_button,
                on_authenticated = send_edit,
                arrow_edge       = 'bottom',
                arrow_alignment  = 'right',
                description      = 'Send the edited message.',
                blocked_widget   = window.message_input,
                on_rejected      = partial(window.set_status, 'Message edit canceled.'),
            )
            return

        send_edit()

    def _send_authorized_message_edit(self,
                                      profile_pub_key : OnionPublicKeyProfile,
                                      address         : str,
                                      message_id      : bytes,
                                      text            : str,
                                      ) -> None:
        """Send the captured edit only while its original editor and profile remain active."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        editing = self._editing_message
        if backend is None or editing is None:
            return
        if (backend.onion_service.profiles.active_profile_pub_key != profile_pub_key
                or self._editing_address != address or editing.message_id != message_id
                or window.selected_address != address or window.message_input.toPlainText() != text):
            window.set_status('Message edit canceled: the editor or active profile changed.')
            return
        original = window.sent_message(address, message_id)
        if original is None:
            self.cancel_message_edit()
            window.set_status('This message is no longer available for editing.')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            return
        recipient = window.backend_recipient(address)
        if not window.traffic_masking_allows_write_to_recipient(recipient):
            return
        try:
            timestamp = backend.edit_message(recipient, original, text)
        except COMPOSER_ACTION_ERRORS as error:
            window.set_status(str(error))
            return
        window.replace_sent_message(address, original.message_id, text, timestamp)
        self.cancel_message_edit()
        window.update_conversation_state()
        window.set_status('Message edit queued')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         File Selection and Confirmation                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def send_file(self) -> None:
        """Select and queue a file for the active contact."""
        window      = _as_transmitter_window(self)
        current_row = window.contacts_widget.currentRow()
        if current_row < 0:
            return
        current = window.contacts_widget.item(current_row)

        address = str(current.data(Qt.ItemDataRole.UserRole))
        if window.is_special_window_address(address):
            window.set_status('Select a contact before sending a file.')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            window.update_conversation_state()
            return

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if not window.traffic_masking_allows_write_to_recipient(window.backend_recipient(address)):
            return

        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key

        dialog = QFileDialog(window, 'Select file to send')
        dialog.setOption(QFileDialog.Option.DontUseNativeDialog, False)
        dialog.setFileMode(QFileDialog.FileMode.ExistingFile)
        dialog.fileSelected.connect(partial(self._confirm_file_selection, profile_pub_key, address))
        show_modeless_dialog(window, dialog)

    def _confirm_file_selection(self,
                                profile_pub_key : OnionPublicKeyProfile,
                                address         : str,
                                path            : str,
                                ) -> None:
        """Reject a picker result if its original sending profile is no longer active."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
            window.set_status('File selection aborted: the active profile changed.')
            return

        self._confirm_or_queue_selected_file(address, path)

    def _confirm_or_queue_selected_file(self,
                                        address : str,
                                        path    : str,
                                        ) -> None:
        """Confirm traffic-masked file delivery or queue the selected file."""
        window = _as_transmitter_window(self)
        if not path:
            return

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            window.update_conversation_state()
            return

        if not window.traffic_masking_allows_write_to_recipient(window.backend_recipient(address)):
            return

        if backend.settings.traffic_masking and backend.settings.confirm_tm_files:
            # Preparation is intentionally reused after confirmation to avoid duplicate work.
            window.set_status('Calculating file delivery estimate')
            try:
                preparation = backend.prepare_traffic_masked_file(
                    window.backend_recipient(address), path)
            except COMPOSER_ACTION_ERRORS as error:
                window.set_status(str(error))
                return

            self._open_traffic_masked_file_confirmation(address, path, preparation)
            return

        self._queue_selected_file(address, path)

    def _open_traffic_masked_file_confirmation(self,
                                               address     : str,
                                               path        : str,
                                               preparation : TrafficMaskedFilePreparation,
                                               ) -> None:
        """Open the attachment-button-anchored traffic-masked file confirmation."""
        window  = _as_transmitter_window(self)
        current = self._traffic_masked_file_confirmation_popover
        if current is not None:
            current.reject()

        packet_count  = preparation.packet_count
        delivery_time = preparation.estimated_delivery_time
        popover       = TrafficMaskedFileConfirmationPopover(window, packet_count, delivery_time)

        self._traffic_masked_file_confirmation_popover = popover

        popover.accepted.connect(partial(self._queue_selected_file, address, path, preparation=preparation))
        popover.rejected.connect(partial(window.set_status, 'File selection aborted'))
        popover.finished.connect(partial(self._clear_traffic_masked_file_confirmation_popover, popover))

        show_modeless_dialog(window, popover, activate=False)
        window.position_traffic_masked_file_confirmation_popover()
        QTimer.singleShot(0, window.position_traffic_masked_file_confirmation_popover)

    def position_traffic_masked_file_confirmation_popover(self) -> None:
        """Place the file confirmation above the attachment button with a right-side arrow."""
        window  = _as_transmitter_window(self)
        popover = self._traffic_masked_file_confirmation_popover
        if popover is None:
            return

        anchor = window.file_button
        if not anchor.isVisible():
            popover.reject()
            return

        width = min(popover.POPOVER_WIDTH, max(300, window.width() - 16))
        popover.setFixedWidth(width)
        popover.adjustSize()

        overlay_height = popover.height()
        anchor_tip     = window.mapFromGlobal(anchor.mapToGlobal(QPoint(anchor.width() // 2, 0)))
        arrow_margin   = popover.ARROW_MARGIN

        x = anchor_tip.x() - (width - arrow_margin)
        x = max(8, min(x, max(8, window.width() - width - 8)))
        y = max(8, anchor_tip.y() - overlay_height)

        popover.setGeometry(x, y, width, overlay_height)
        popover.set_arrow_tip_x(anchor_tip.x() - x)
        if popover.isVisible():
            popover.raise_()

    def dismiss_traffic_masked_file_confirmation_popover(self) -> None:
        """Close an active traffic-masked file confirmation as rejected."""
        if self._traffic_masked_file_confirmation_popover is not None:
            self._traffic_masked_file_confirmation_popover.reject()

    def _clear_traffic_masked_file_confirmation_popover(self,
                                                        popover : TrafficMaskedFileConfirmationPopover,
                                                        _result : int = 0,
                                                        ) -> None:
        """Release the traffic-masked file confirmation after it closes."""
        if self._traffic_masked_file_confirmation_popover is popover:
            self._traffic_masked_file_confirmation_popover = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         File Queue Completion                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _queue_selected_file(self,
                             address     : str,
                             path        : str,
                             preparation : O[TrafficMaskedFilePreparation] = None,
                             ) -> None:
        """Authenticate the selected file and captured recipient before queueing."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            window.update_conversation_state()
            return
        if not window.traffic_masking_allows_write_to_recipient(window.backend_recipient(address)):
            return

        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key

        recipient_name = address
        if window.is_group_selector(address):
            group = window.groups_by_id.get(window.group_id_from_selector(address))
            if group is not None:
                recipient_name = group.name
        else:
            contact = window.contact_for_address(address)
            if contact is not None:
                recipient_name = contact.nick

        send_file = partial(self._send_selected_file, profile_pub_key, address, path, preparation)
        if backend.settings.auth_send_file:
            window.open_action_authentication(
                owner            = window,
                anchor           = window.file_button,
                on_authenticated = send_file,
                arrow_edge       = 'bottom',
                arrow_alignment  = 'right',
                description      = f'Send {Path(path).name} to {recipient_name}.',
                on_rejected      = partial(window.set_status, 'File sending canceled.'),
            )
            return

        send_file()

    def _send_selected_file(self,
                            profile_pub_key : OnionPublicKeyProfile,
                            address         : str,
                            path            : str,
                            preparation     : O[TrafficMaskedFilePreparation],
                            ) -> None:
        """Queue the authorized file only while its sending profile remains active."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return
        if backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
            window.set_status('File sending aborted: the active profile changed.')
            return
        if window.contact_waiting_for_receiver_psk(address):
            window.set_status(PSK_IMPORT_PENDING_PLACEHOLDER)
            window.update_conversation_state()
            return
        recipient = window.backend_recipient(address)
        if not window.traffic_masking_allows_write_to_recipient(recipient):
            return
        window.set_status('Preparing file')

        try:
            if preparation is None:
                file_display = backend.send_file(recipient, path)
            else:
                file_display = backend.send_file(
                    recipient, path, preparation=preparation)
        except COMPOSER_ACTION_ERRORS as error:
            window.set_status(str(error))
            return

        window.append_message_history(address,
                                      MessageHistoryDisplay(timestamp       = datetime.now(),
                                                            sender          = 'You',
                                                            content         = file_display.file_name,
                                                            whisper         = False,
                                                            event           = True,
                                                            cancel_batch_id = file_display.cancel_batch_id,
                                                            cancel_kind     = PayloadType.FILE,
                                                            is_from_user    = True,
                                                            file_name       = file_display.file_name,
                                                            file_size       = file_display.file_size))
        window.message_input.clear()
        window.set_status(f"File queued: {file_display.file_name}")

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Composer Aliases and Feedback                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _process_command_aliases(text: str) -> str:
        """Map GUI composer aliases to the matching slash commands."""
        if text == ' ':
            return f'/{TxCommand.UNREAD}'

        if text == '//':
            return f'/{TxCommand.CMD}'

        return text

    def update_send_button_style(self, _text: str = '') -> None:
        """Refresh send-button readiness styling from composer text."""
        window        = _as_transmitter_window(self)
        text          = self._process_command_aliases(window.message_input.toPlainText())
        ready_to_send = bool(text.strip() or text.startswith('/'))
        value         = 'true' if ready_to_send else 'false'
        self._set_send_button_property('readyToSend', value)

    def _flash_send_button(self) -> None:
        """Briefly show the send pressed color after a queued message."""
        self._set_send_button_property('sendFlash', 'true')
        self._send_flash_timer.start()

    def _clear_send_button_flash(self) -> None:
        """Clear send feedback after the most recent queued message."""
        self._set_send_button_property('sendFlash', 'false')

    def _set_send_button_property(self, name: str, value: str) -> None:
        """Set a dynamic send-button property and refresh stylesheet matching."""
        window = _as_transmitter_window(self)
        window.set_widget_property(window.send_button, name, value)
