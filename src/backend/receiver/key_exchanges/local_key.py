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
from typing import TYPE_CHECKING

from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.entities.confirm_code import ConfirmationCode
from src.common.exceptions import SoftError

if TYPE_CHECKING:
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_settings import Settings
    from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
    from src.gui.receiver.backend_and_state.window_state import WindowList


def decrypt_local_key(local_key_db    : 'LocalKeyDB',
                      datagram        : 'DatagramReceiverLocalKey',
                      lkpk_hashes     : list['LKPKHash'],
                      datagram_hashes : list[bytes],
                      settings        : 'Settings',
                      queues          : 'RxQueue'
                      ) -> tuple['datetime', ConfirmationCode]:
    """Decrypt local key packet."""
    _ = (local_key_db, datagram, lkpk_hashes, datagram_hashes, settings, queues)

    raise SoftError('Local key import requires the Receiver GUI.', output=False)


def process_local_key(datagram      : 'DatagramReceiverLocalKey',
                      window_list   : 'WindowList',
                      local_key_db  : 'LocalKeyDB',
                      settings      : 'Settings',
                      lkpk_hashes   : list[LKPKHash],
                      packet_hashes : list[bytes],
                      queues        : 'RxQueue'
                      ) -> None:
    """Decrypt local key packet and add local contact/keyset."""
    first_local_key = not local_key_db.has_keyset

    try:
        if datagram.datagram_hash in packet_hashes:
            raise SoftError('Error: Received old local key packet.', output=False)

        ts, c_code = decrypt_local_key(local_key_db, datagram, lkpk_hashes, packet_hashes, settings, queues)

        sys_msg_win = window_list.sys_msg_win
        sys_msg_win.add_new_system_message(ts, f'Local key successfully installed. Confirmation code: {c_code.hr_code}')

        if first_local_key:
            window_list.active_win = sys_msg_win

        raise SoftError('Added new local key.', window=sys_msg_win, ts=ts, output=False)

    except (EOFError, KeyboardInterrupt):
        message = 'Local key setup aborted.'

        if window_list.active_win is not None and not first_local_key:
            window_list.active_win.mark_read()

        raise SoftError(message, output=False)


def local_key_rdy(ts           : 'datetime',
                  window_list  : 'WindowList',
                  contact_list : 'ContactList',
                  local_key_db : 'LocalKeyDB',
                  queues       : 'RxQueue'
                  ) -> None:
    """Notify the GUI which installed local key authenticated setup completion."""
    message = 'Successfully completed the local key setup.'

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, message)
    queues.receiver_local_key_setup_done.put(local_key_db.lkpk_hash)

    active_win = window_list.active_win

    if contact_list.has_contacts:
        if active_win is not None and active_win.is_chat_window:
            active_win.mark_read()
