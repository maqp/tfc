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

from datetime import datetime
from pathlib import Path
from typing import Optional as O, TYPE_CHECKING
from urllib.parse import unquote

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtGui import QContextMenuEvent, QMouseEvent
from PySide6.QtWidgets import QMenu, QWidget

from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.common.statics import DataDir
from src.gui.common.file_manager import open_file_in_disposable_vm, reveal_file_in_manager
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay, FileTransferDisplay
from src.gui.receiver.common import RECEIVED_FILE_LINK_PREFIX

if TYPE_CHECKING:
    from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
    from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog


def received_file_path(anchor: str) -> O[Path]:
    """Resolve a received-file anchor and confine it to the reception directory."""
    if not anchor.startswith(RECEIVED_FILE_LINK_PREFIX):
        return None

    encoded_path = anchor[len(RECEIVED_FILE_LINK_PREFIX):]
    if not encoded_path:
        return None

    try:
        received_root = Path(DataDir.RECEIVED_FILES).expanduser().resolve()
        file_path     = Path(unquote(encoded_path)).expanduser().resolve()
        file_path.relative_to(received_root)
    except (OSError, ValueError):
        return None

    return file_path


class ReceiverFileReceptionMixin:
    """Renders per-conversation file progress and handles completed-file anchors."""
    _conversation_state : 'ReceiverConversationState'
    _messages           : 'EphemeralMsgLog'
    _messages_viewport  : QWidget

    if TYPE_CHECKING:
        def _render_active_conversation(self,
                                        *,
                                        preserve_scroll         : bool = False,
                                        auto_scroll_near_bottom : bool = False,
                                        ) -> None: ...

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _show_received_file_menu(self,
                                event : QContextMenuEvent,
                                *,
                                qubes : bool,
                                ) -> bool:
        """Replace the received-file context menu with file-location and Qubes actions."""
        anchor = self._messages.anchorAt(event.pos())
        if not anchor.startswith(RECEIVED_FILE_LINK_PREFIX):
            return False

        event.accept()
        if received_file_path(anchor) is None:
            return True

        menu = QMenu(self._messages)
        menu.aboutToHide.connect(menu.deleteLater)
        location_action = menu.addAction('Open file location')
        location_action.triggered.connect(lambda: self._reveal_received_file_anchor(anchor))
        if qubes:
            disposable_action = menu.addAction('Open in disposable VM')
            disposable_action.triggered.connect(lambda: self._open_received_file_in_disposable_vm(anchor))
        menu.popup(event.globalPos())
        return True

    def _handle_transcript_mouse_event(self, watched: QObject, event: QEvent) -> bool:
        """Handle clicked transfer-window links."""
        if watched is not self._messages_viewport:
            return False

        # Restore the normal cursor whenever the pointer leaves the transcript.
        if event.type() == QEvent.Type.Leave:
            self._messages_viewport.unsetCursor()
            return False

        if not isinstance(event, QMouseEvent):
            return False

        # Show link affordance only while the pointer is over a completed-file anchor.
        if event.type() == QEvent.Type.MouseMove:
            anchor = self._messages.anchorAt(event.position().toPoint())
            if anchor.startswith(RECEIVED_FILE_LINK_PREFIX):
                self._messages_viewport.setCursor(Qt.CursorShape.PointingHandCursor)
            else:
                self._messages_viewport.unsetCursor()
            return False

        if event.type() != QEvent.Type.MouseButtonDblClick or event.button() != Qt.MouseButton.LeftButton:
            return False

        # Resolve a double-clicked received-file link without opening the file itself.
        anchor = self._messages.anchorAt(event.position().toPoint())
        if not self._reveal_received_file_anchor(anchor):
            return False

        event.accept()
        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _reveal_received_file_anchor(anchor: str) -> bool:
        """Reveal a completed received file in its directory without opening it."""
        file_path = received_file_path(anchor)
        if file_path is None:
            return False
        return reveal_file_in_manager(file_path)

    @staticmethod
    def _open_received_file_in_disposable_vm(anchor: str) -> bool:
        """Recheck the received path before passing it to the Qubes command."""
        file_path = received_file_path(anchor)
        if file_path is None:
            return False
        return open_file_in_disposable_vm(file_path)

    def set_file_transfer_status(self, file_transfers: list[FileTransferDisplay | PendingFileNotice]) -> None:
        """Apply the latest Receiver file-transfer and approval snapshot."""
        state = self._conversation_state
        affected_uids = {transfer.uid for transfer in state.file_transfers}
        affected_uids.update(file.uid for file in state.pending_files)
        affected_uids.update(transfer.uid for transfer in file_transfers)

        state.file_transfers = [transfer for transfer in file_transfers if isinstance(transfer, FileTransferDisplay)]
        state.pending_files  = [transfer for transfer in file_transfers if isinstance(transfer, PendingFileNotice)]

        pending = {(file.uid, file.timestamp) for file in state.pending_files}
        state.multicast_file_receptions = {
            transfer_id: transfer
            for transfer_id, transfer in state.multicast_file_receptions.items()
            if (transfer.uid, transfer.timestamp) not in pending
        }

        if state.active_uid in affected_uids:
            self._render_active_conversation(preserve_scroll=True, auto_scroll_near_bottom=True)

    def apply_file_reception_progress(self, updates: list[FileReceptionDisplay]) -> None:
        """Apply Relay multicast fragment progress to contact conversation bubbles."""
        if not updates:
            return

        completed_files = {(file.uid, file.timestamp) for file in self._conversation_state.pending_files}
        for uid in {update.uid for update in updates}:
            messages = self._conversation_state.live_messages_by_uid.get(uid, [])
            completed_files.update((uid, message.timestamp) for message in messages
                                if message.event and message.file_name is not None)

        affected_uids: set[str] = set()
        receptions = self._conversation_state.multicast_file_receptions
        for update in updates:
            # The stored-file event can arrive before the last progress update.
            if update.timestamp is not None and (update.uid, update.timestamp) in completed_files:
                continue
            affected_uids.add(update.uid)
            if update.current == 1:
                stale_ids = [transfer_id for transfer_id, transfer in receptions.items()
                             if transfer.uid == update.uid and transfer_id != update.transfer_id]
                for transfer_id in stale_ids:
                    receptions.pop(transfer_id, None)
            receptions[update.transfer_id] = update

        if self._conversation_state.active_uid in affected_uids:
            self._render_active_conversation(preserve_scroll=True, auto_scroll_near_bottom=True)

    def active_file_receptions(self, uid: str) -> list[FileReceptionDisplay]:
        """Return traffic-masked and multicast receptions for one conversation."""
        receptions = [FileReceptionDisplay(transfer_id = f'traffic-masking:{transfer.uid}',
                                           uid         = transfer.uid,
                                           sender      = transfer.sender,
                                           file_name   = transfer.file_name,
                                           size        = transfer.size,
                                           percent     = transfer.percent,
                                           current     = round(transfer.percent * 100),
                                           total       = 100,
                                           source      = 'traffic-masking')
                      for transfer in self._conversation_state.file_transfers
                      if transfer.uid == uid]
        receptions.extend(transfer for transfer in self._conversation_state.multicast_file_receptions.values()
                          if transfer.uid == uid)
        return sorted(receptions, key=lambda transfer: transfer.timestamp or datetime.min)

    def finish_file_reception(self, uid: str, timestamp: datetime) -> None:
        """Remove multicast progress after its stored-file event reaches the conversation."""
        receptions    = self._conversation_state.multicast_file_receptions
        exact_matches = [transfer_id for transfer_id, transfer in receptions.items()
                         if transfer.uid == uid and transfer.timestamp == timestamp]
        if exact_matches:
            for transfer_id in exact_matches:
                receptions.pop(transfer_id, None)
            return

        completed = [transfer_id for transfer_id, transfer in receptions.items()
                     if transfer.uid == uid and transfer.percent >= 1.0]
        if completed:
            receptions.pop(completed[0], None)
