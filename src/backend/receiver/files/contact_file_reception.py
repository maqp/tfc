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

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from queue import Empty
from typing import TYPE_CHECKING
from uuid import uuid4

from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError
from src.common.statics import DataDir, FileReceptionMode, Origin, ReceiverLimits
from src.common.utils.conversion import human_readable_size
from src.common.utils.io import store_unique

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.entities.nick import Nick
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.gui.receiver.backend_and_state.window_state import RxWindow, WindowList


@dataclass(frozen=True, slots=True)
class PendingFileNotice:
    """Metadata shown on Receiver for a file awaiting a decision."""

    file_id   : bytes
    uid       : str
    timestamp : datetime
    file_name : str
    size      : str


@dataclass(frozen=True, slots=True)
class PendingContactFile:
    """Authenticated file bytes held in the Receiver output process."""

    notice      : PendingFileNotice
    contact_uid : WindowUID
    data        : bytes


class PendingContactFiles:
    """Hold files in memory while they await Receiver approval."""

    def __init__(self) -> None:
        """Create an empty pending file collection."""
        self._files: dict[bytes, PendingContactFile] = {}

    def add(self,
            timestamp   : datetime,
            contact_uid : WindowUID,
            file_name   : str,
            file_data   : bytes,
            ) -> None:
        """Retain a complete file and publish only its metadata to the GUI."""
        pending_bytes = sum(len(file.data) for file in self._files.values())
        if (len(self._files) >= ReceiverLimits.PENDING_FILE_COUNT
                or pending_bytes + len(file_data) > ReceiverLimits.PAYLOAD_BYTES):
            raise SoftError('Discarded incoming file because the approval queue is full.')

        file_id = uuid4().bytes
        notice  = PendingFileNotice(file_id, str(contact_uid), timestamp, file_name, human_readable_size(len(file_data)))

        self._files[file_id] = PendingContactFile(notice, contact_uid, file_data)

    def notices(self) -> list[PendingFileNotice]:
        """Return the snapshot of files awaiting approval."""
        return [file.notice for file in self._files.values()]

    def clear(self, queues: 'RxQueue') -> None:
        """Discard pending files and drain the Receiver's queued decisions."""
        self._files.clear()

        # Decisions still in transit refer to file IDs that are already gone.
        while True:
            try:
                queues.receiver_file_decisions.get_nowait()
            except Empty:
                return

    def discard_unavailable(self, contact_list: 'ContactList') -> None:
        """Discard files from removed or blocked contacts and automatic rejects."""
        for file_id, file in list(self._files.items()):
            if self._available_contact(contact_list, file.contact_uid) is None:
                del self._files[file_id]

    def apply_decision(self, queues: 'RxQueue', window_list: 'WindowList') -> None:
        """Process one local decision, retaining accepted files if saving fails."""
        try:
            file_id, accept = queues.receiver_file_decisions.get_nowait()
        except Empty:
            return

        file = self._files.get(file_id)
        if file is None:
            return

        contact = self._available_contact(window_list.contact_list, file.contact_uid)
        if not accept or contact is None:
            del self._files[file_id]
            return

        window = window_list.get_or_create_window(file.contact_uid)
        try:
            store_contact_file(file.notice.timestamp, contact, contact.nick, file.notice.file_name, file.data, window)
        except (OSError, SoftError) as exc:
            raise SoftError(f'Unable to save received file: {exc}', window=window_list.sys_msg_win) from exc

        del self._files[file_id]

    @staticmethod
    def _available_contact(contact_list: 'ContactList', contact_uid: WindowUID) -> 'Contact | None':
        """Find the contact if it still permits file reception."""
        try:
            contact = contact_list.get_contact_by_window_uid(contact_uid)
        except KeyError:
            return None

        if contact.is_blocked or contact.file_reception == FileReceptionMode.REJECT_AUTOMATICALLY:
            return None
        return contact


def receive_contact_file(timestamp         : datetime,
                         contact           : 'Contact',
                         nick              : 'Nick',
                         file_name         : str,
                         file_data         : bytes,
                         window_list       : 'WindowList',
                         *,
                         use_active_window : bool,
                         masked_transfer   : bool   = False,
                         origin            : Origin = Origin.CONTACT,
                         ) -> None:
    """Apply the contact's reception policy to an authenticated file."""
    mode = FileReceptionMode.ACCEPT_AUTOMATICALLY if origin == Origin.USER else contact.file_reception
    if mode == FileReceptionMode.REJECT_AUTOMATICALLY or (origin == Origin.CONTACT and contact.is_blocked):
        return

    contact_uid = WindowUID.for_contact(contact)
    if mode == FileReceptionMode.ACCEPT_MANUALLY:
        try:
            window_list.pending_contact_files.add(timestamp, contact_uid, file_name, file_data)
        except SoftError as exc:
            raise SoftError(str(exc), window=window_list.sys_msg_win, ts=timestamp) from exc
        return

    if use_active_window and window_list.active_win is not None:
        window = window_list.active_win
    else:
        window = window_list.get_or_create_window(contact_uid)

    try:
        store_contact_file(timestamp, contact, nick, file_name, file_data, window, masked_transfer=masked_transfer)
    except OSError as exc:
        raise SoftError(f'Unable to save received file: {exc}', window=window_list.sys_msg_win) from exc


def store_contact_file(timestamp       : datetime,
                       contact         : 'Contact',
                       nick            : 'Nick',
                       file_name       : str,
                       file_data       : bytes,
                       window          : 'RxWindow',
                       *,
                       masked_transfer : bool = False,
                       ) -> None:
    """Write the received file and publish its stored-file event."""
    sender_dir_name = nick.sender_dir_name
    if sender_dir_name in ('', '.', '..') or Path(sender_dir_name).name != sender_dir_name:
        raise SoftError('Error: Invalid received-file directory name.')

    # Keep the original path so private storage checks every component for symlinks.
    file_dir   = Path(DataDir.RECEIVED_FILES) / sender_dir_name
    final_name = store_unique(file_dir  = str(file_dir),
                              file_name = file_name,
                              file_data = file_data,
                              atomic    = True)

    preposition = 'into' if masked_transfer else 'as'
    message     = f"Stored file from {nick} {preposition} '{final_name}'."

    window.add_new_message(timestamp,
                           contact,
                           Origin.CONTACT,
                           message,
                           event_msg = True,
                           file_name = final_name,
                           file_size = human_readable_size(len(file_data)),
                           file_path = str(file_dir / final_name))
