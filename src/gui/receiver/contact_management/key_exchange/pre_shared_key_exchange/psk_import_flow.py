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

from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QPoint, QTimer
from PySide6.QtWidgets import QFileDialog, QLabel, QWidget

from src.common.statics import KexType
from src.gui.common.theme.colors import TEXT_CAUTION
from src.gui.common.widgets.dialogs import show_modeless_dialog
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_backend import (
    INVALID_PSK_PASSWORD_OR_FILE,
    ReceiverContactPSKImportBackend,
)
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_dialogs import PSKImportPasswordPopover
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_models import ReceiverPSKImportDisplay

if TYPE_CHECKING:
    from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.printed_psk_import_view import ReceiverPrintedPSKImportView
    from src.gui.receiver.main_window.conversation_pane.conversation_pane import ReceiverConversationPane
    from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
    from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow


def _as_receiver_main_window(flow: 'ReceiverPSKImportFlow') -> 'ReceiverMainWindow':
    """Narrow the PSK workflow mixin to its concrete Receiver page host."""
    return cast('ReceiverMainWindow', cast(object, flow))


class ReceiverPSKImportFlow:
    """File picker, password popover, and import result handling."""

    _backend                : O[ReceiverContactPSKImportBackend]
    _conversation_state     : 'ReceiverConversationState'
    _conversation_pane      : 'ReceiverConversationPane'
    _conversation_header    : QWidget
    _conversation_title     : QLabel
    _printed_psk_import     : 'ReceiverPrintedPSKImportView'
    _psk_import_file_dialog : O[QFileDialog]
    _psk_import_popover     : O[PSKImportPasswordPopover]
    _psk_import_uid         : O[str]
    _printed_psk_import_uid : O[str]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _initialize_psk_import_flow(self) -> None:
        """Initialize contact PSK workflow state and connect its embedded views."""
        self._psk_import_popover     = None
        self._psk_import_file_dialog = None
        self._psk_import_uid         = None
        self._printed_psk_import_uid = None

        self._printed_psk_import.import_requested.connect(self._import_printed_contact_psk)
        self._printed_psk_import.cancel_requested.connect(self._close_printed_psk_import_view)

    def open_contact_psk_import_for_uid(self, uid: str) -> None:
        """Select a contact and open the import flow for its stored PSK medium."""
        window = _as_receiver_main_window(self)
        if self._backend is None:
            window.add_local_system_message('Receiver backend is not ready.')
            return

        if uid not in self._conversation_state.conversations_by_uid:
            window.refresh_conversations(uid, preserve_scroll=True)

        conversation = self._conversation_state.conversations_by_uid.get(uid)
        if conversation is None:
            window.add_local_system_message('Select a contact before importing a PSK file.')
            return

        if self._conversation_state.active_uid != uid:
            window.refresh_conversations(uid, preserve_scroll=True)

        QTimer.singleShot(0, lambda: self._open_contact_psk_import(uid))

    def _open_contact_psk_import(self, requested_uid: O[str] = None) -> None:
        """Open the printed form or file picker using the contact's exchange type."""
        if requested_uid is not None:
            # A deferred request must not turn into an action for a different selection.
            if requested_uid != self._conversation_state.active_uid:
                return
            # Retransmitted commands must not replace an import already being entered.
            if requested_uid == self._psk_import_uid or requested_uid == self._printed_psk_import_uid:
                return

        conversation = self._active_contact_for_psk_import()
        if conversation is None:
            return

        self._close_psk_import_popover()
        self._close_printed_psk_import_view()
        if conversation.kex_type == KexType.PSK_PRINTOUT:
            self._open_printed_psk_import_view()
        elif conversation.kex_type == KexType.PSK_THUMB_DRIVE:
            self._open_contact_psk_file_dialog()
        else:
            _as_receiver_main_window(self).add_local_system_message('Contact has no PSK import medium.')

    def _open_contact_psk_file_dialog(self) -> None:
        """Open a file picker for importing the active contact's PSK."""
        conversation = self._active_contact_for_psk_import()
        if conversation is None:
            return

        # Restrict selection to an existing PSK file while preserving access to renamed media files.
        host_widget = _as_receiver_main_window(self)
        dialog      = QFileDialog(host_widget, "Select Contact's PSK File")
        dialog.setOption(QFileDialog.Option.DontUseNativeDialog, False)
        dialog.setFileMode(QFileDialog.FileMode.ExistingFile)
        dialog.setNameFilter('PSK files (*.psk*);;All files (*)')
        self._psk_import_file_dialog = dialog
        self._psk_import_uid         = conversation.uid
        dialog.accepted.connect(lambda file_dialog=dialog, selected_conversation=conversation:
                                self._contact_psk_file_selected(file_dialog, selected_conversation))
        dialog.rejected.connect(lambda: _as_receiver_main_window(self).add_local_system_message(
            'Contact PSK import canceled.'))
        dialog.finished.connect(lambda _result, file_dialog=dialog: self._clear_psk_import_file_dialog(file_dialog))
        show_modeless_dialog(host_widget, dialog)

    def _clear_psk_import_file_dialog(self, dialog: QFileDialog) -> None:
        """Release the file picker without clearing ownership of its password popover."""
        if self._psk_import_file_dialog is dialog:
            self._psk_import_file_dialog = None
            if self._psk_import_popover is None:
                self._psk_import_uid = None

    def _contact_psk_file_selected(self,
                                   dialog       : QFileDialog,
                                   conversation : ConversationDisplay,
                                   ) -> None:
        """Open the password popover for the selected contact PSK file."""
        selected_files = dialog.selectedFiles()
        if not selected_files:
            _as_receiver_main_window(self).add_local_system_message('Contact PSK import canceled.')
            return

        active = self._conversation_state.conversations_by_uid.get(self._conversation_state.active_uid or '')
        if not self._psk_import_view_belongs_to(active, conversation.uid):
            return

        self._open_contact_psk_password_popover(conversation, selected_files[0])

    def _open_printed_psk_import_view(self) -> None:
        """Open the conversation-pane form for importing a printed contact PSK."""
        conversation = self._active_contact_for_psk_import()
        if conversation is None:
            return

        self._close_psk_import_popover()
        self._printed_psk_import_uid = conversation.uid
        self._set_printed_psk_import_title(conversation)
        self._printed_psk_import.reset()
        self._conversation_pane.show_printed_psk_import()
        QTimer.singleShot(0, self._printed_psk_import.focus_psk)

    def _open_contact_psk_password_popover(self,
                                           conversation : ConversationDisplay,
                                           file_path    : str,
                                           ) -> None:
        """Open the PSK import password popover under the conversation header."""
        if self._psk_import_popover is not None:
            self._psk_import_popover.reject()

        popover = PSKImportPasswordPopover(_as_receiver_main_window(self), conversation.name, file_path)
        self._psk_import_popover = popover
        self._psk_import_uid = conversation.uid
        popover.import_requested.connect(
            lambda password_popover=popover, uid=conversation.uid: self._import_contact_psk(password_popover, uid)
        )
        popover.finished.connect(
            lambda _result, password_popover=popover: self._clear_psk_import_popover(password_popover))
        popover.rejected.connect(lambda: _as_receiver_main_window(self).add_local_system_message(
            'Contact PSK import canceled.'))
        QTimer.singleShot(0, self._position_psk_import_popover)
        self._position_psk_import_popover()
        QTimer.singleShot(0, popover.focus_password)

    def _import_contact_psk(self,
                            popover : PSKImportPasswordPopover,
                            uid     : str,
                            ) -> None:
        """Import the selected PSK file using the entered password."""
        if self._backend is None:
            popover.set_status('Receiver backend is not ready.')
            return

        try:
            imported = self._backend.import_contact_psk(uid, popover.file_path, popover.password)
        except RuntimeError as error:
            message = str(error)
            if message == INVALID_PSK_PASSWORD_OR_FILE:
                popover.set_status(message, TEXT_CAUTION)
            else:
                popover.set_status(message)
            popover.focus_password()
            return

        popover.accept()
        self._conversation_pane.show_messages()
        self._finish_contact_psk_import(imported)

    def _import_printed_contact_psk(self,
                                    encoded_psk : str,
                                    password    : str,
                                    ) -> None:
        """Import the active contact's printed PSK using the entered password."""
        if self._backend is None:
            self._printed_psk_import.set_status('Receiver backend is not ready.')
            return

        uid = self._printed_psk_import_uid
        if uid is None:
            self._printed_psk_import.set_status('Select a contact before importing a printed PSK.')
            return

        try:
            imported = self._backend.import_printed_contact_psk(uid, encoded_psk, password)
        except RuntimeError as error:
            message = str(error)
            if message == INVALID_PSK_PASSWORD_OR_FILE:
                self._printed_psk_import.set_status(message, TEXT_CAUTION)
            else:
                self._printed_psk_import.set_status(message)
            self._printed_psk_import.focus_password()
            return

        self._close_printed_psk_import_view()
        self._finish_contact_psk_import(imported)

    def _finish_contact_psk_import(self, imported: ReceiverPSKImportDisplay) -> None:
        """Report the imported contact's PSKs in System Messages."""
        window = _as_receiver_main_window(self)
        window.add_local_system_message(f'Imported PSKs for {imported.contact_name}.')

    def _active_contact_for_psk_import(self) -> O[ConversationDisplay]:
        """Return the active contact conversation for PSK import."""
        window = _as_receiver_main_window(self)
        if self._backend is None:
            window.add_local_system_message('Receiver backend is not ready.')
            return None

        active_uid = self._conversation_state.active_uid
        if active_uid in (None, SYSTEM_LOG_UID):
            window.add_local_system_message('Select a contact before importing a PSK.')
            return None

        conversation = self._conversation_state.conversations_by_uid.get(active_uid)
        if conversation is None or conversation.kind != 'contact':
            window.add_local_system_message('Select a contact before importing a PSK.')
            return None

        if not conversation.uses_psk:
            window.add_local_system_message(f"Contact '{conversation.name}' does not use PSK.")
            return None

        if conversation.psk_available:
            window.add_local_system_message(f"Contact PSK for '{conversation.name}' has already been imported.")
            return None

        return conversation

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _position_psk_import_popover(self) -> None:
        """Place the PSK import password popover under the conversation header."""
        if self._psk_import_popover is None:
            return

        self._psk_import_popover.adjustSize()
        host_widget    = _as_receiver_main_window(self)
        overlay_width  = self._psk_import_popover.width()
        overlay_height = self._psk_import_popover.height()
        header_point   = self._psk_import_anchor_tip()
        right_offset   = 42
        header_gap     = 12

        x = header_point.x() - overlay_width + right_offset
        y = header_point.y() + header_gap
        x = max(8, min(x, host_widget.width()  - overlay_width  - 8))
        y = max(8 + header_gap, min(y, host_widget.height() - overlay_height - 8))

        self._psk_import_popover.move(x, y)
        self._psk_import_popover.show()
        self._psk_import_popover.raise_()

    def _psk_import_anchor_tip(self) -> QPoint:
        """Return a point near the lower-right corner of the header in page coordinates."""
        host_widget = _as_receiver_main_window(self)
        return host_widget.mapFromGlobal(self._conversation_header.mapToGlobal(
            QPoint(max(0, self._conversation_header.width() - 28), self._conversation_header.height())))

    def _clear_psk_import_popover(self, popover: PSKImportPasswordPopover) -> None:
        """Release the PSK import password popover reference once it closes."""
        if self._psk_import_popover is popover:
            self._psk_import_popover = None
            self._psk_import_uid     = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _sync_psk_import_popover(self, conversation: O[ConversationDisplay] = None) -> None:
        """Close an open PSK import popover when the selected conversation no longer owns it."""
        self._sync_printed_psk_import_view(conversation)

        if self._psk_import_popover is None:
            return

        if conversation is None:
            conversation = self._conversation_state.conversations_by_uid.get(self._conversation_state.active_uid or '')

        if not self._psk_import_view_belongs_to(conversation, self._psk_import_uid):
            self._psk_import_popover.reject()

    def _close_psk_import_popover(self) -> None:
        """Close any open PSK import password popover."""
        if self._psk_import_popover is not None:
            self._psk_import_popover.reject()

    def _sync_printed_psk_import_view(self, conversation: O[ConversationDisplay] = None) -> None:
        """Close printed PSK entry when the selected conversation no longer owns it."""
        if self._printed_psk_import_uid is None:
            return

        if conversation is None:
            conversation = self._conversation_state.conversations_by_uid.get(self._conversation_state.active_uid or '')

        if conversation is not None and self._psk_import_view_belongs_to(conversation, self._printed_psk_import_uid):
            self._set_printed_psk_import_title(conversation)
            return

        self._close_printed_psk_import_view()

    def _set_printed_psk_import_title(self, conversation: ConversationDisplay) -> None:
        """Show printed PSK import title for the active contact."""
        self._conversation_title.setText(f'Type the printed PSK from {conversation.name}')

    def _close_printed_psk_import_view(self) -> None:
        """Close the printed PSK import view and return to the message log."""
        self._printed_psk_import_uid = None
        self._printed_psk_import.reset()
        conversation = self._conversation_state.conversations_by_uid.get(self._conversation_state.active_uid or '')
        if conversation is not None and conversation.kind == 'contact':
            self._conversation_title.setText(conversation.name)

        self._conversation_pane.show_messages()

    @staticmethod
    def _psk_import_view_belongs_to(conversation : O[ConversationDisplay],
                                    uid          : O[str],
                                    ) -> bool:
        """Return True when a PSK import view still belongs to the active contact."""
        return (conversation is not None
                and uid is not None
                and conversation.kind == 'contact'
                and conversation.uses_psk
                and not conversation.psk_available
                and conversation.uid == uid)
