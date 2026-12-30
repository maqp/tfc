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

import zlib

from datetime import datetime
from typing import TYPE_CHECKING

import nacl.exceptions

from src.backend.receiver.files.contact_file_reception import receive_contact_file
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength, FileReceptionMode, RelayLimits
from src.common.utils.encoding import decompress, padded_bytes_to_str

if TYPE_CHECKING:
    from src.common.crypto.pt_ct import MulticastFileCT
    from src.common.types_compound import FileBufferDict, FileKeyDict
    from src.database.db_contacts import ContactList
    from src.database.db_settings import Settings
    from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
    from src.gui.receiver.backend_and_state.window_state import WindowList


MAX_PENDING_FILE_BYTES = RelayLimits.MAX_FILE_SIZE


def discard_unavailable_contact_files(contact_list : 'ContactList',
                                      file_keys    : 'FileKeyDict',
                                      file_buf     : 'FileBufferDict',
                                      ) -> None:
    """Discard pending file keys and ciphertext from blocked or removed contacts."""
    for cache_key in list(file_keys):
        if is_blocked_or_removed(contact_list, cache_key[0]):
            del file_keys[cache_key]

    for window_uid in list(file_buf):
        if is_blocked_or_removed(contact_list, window_uid):
            del file_buf[window_uid]


def is_blocked_or_removed(contact_list: 'ContactList', window_uid: WindowUID) -> bool:
    """Check the current contact state within the file's local profile."""
    try:
        contact = contact_list.get_contact_by_window_uid(window_uid)
    except KeyError:
        return True

    return bool(contact.is_blocked)


def cache_or_store_file(datagram     : 'DatagramFileMulticast',
                        file_keys    : 'FileKeyDict',
                        file_buf     : 'FileBufferDict',
                        contact_list : 'ContactList',
                        window_list  : 'WindowList',
                        settings     : 'Settings'
                        ) -> None:
    """Validate received file and process or cache it."""
    onion_pub_key   = datagram.pub_key_contact
    profile_pub_key = datagram.profile_pub_key
    file_ct         = datagram.file_ct
    ts              = datagram.ts

    if not contact_list.has_onion_pub_key(onion_pub_key, profile_pub_key):
        raise SoftError('File from an unknown address.', output=False)

    contact    = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    window_uid = WindowUID.for_contact(contact)

    if contact.is_blocked:
        raise SoftError('Discarded file from blocked contact.', output=False)

    if contact.file_reception == FileReceptionMode.REJECT_AUTOMATICALLY:
        raise SoftError(f'Alert! Discarded file from {contact.nick} as file reception for them is disabled.',
                        window=window_list.sys_msg_win, bold=True, ts=ts)

    dict_key = (window_uid, file_ct.ct_hash)

    if dict_key in file_keys:
        store_file(file_keys, contact_list, window_list, settings, ts, dict_key, file_ct)
        file_buf.pop(window_uid, None)
    else:
        # Count the replacement only once while bounding all unauthenticated ciphertexts.
        pending_bytes = sum(len(cached_ct.ct_bytes)
                            for uid, (_, cached_ct) in file_buf.items() if uid != window_uid)
        if pending_bytes + len(file_ct.ct_bytes) > MAX_PENDING_FILE_BYTES:
            raise SoftError('Error: Discarded file awaiting a decryption key: pending-file cache is full.',
                            window=window_list.sys_msg_win)

        file_buf[window_uid] = (ts, file_ct)


def store_file(file_keys    : 'FileKeyDict',
               contact_list : 'ContactList',
               window_list  : 'WindowList',
               settings     : 'Settings',
               ts           : 'datetime',
               key_id       : tuple[WindowUID, bytes],
               file_ct      : 'MulticastFileCT',
               ) -> None:
    """Authenticate a received file, consume its key, and apply reception policy."""
    window_uid, _ = key_id
    contact       = contact_list.get_contact_by_window_uid(window_uid)
    nick          = contact.nick

    try:
        file_pt = file_keys[key_id].auth_and_decrypt(file_ct)
    except (nacl.exceptions.CryptoError, ValidationError) as exc:
        raise SoftError(f'Error: Decryption key for file from {nick} was invalid.') from exc

    # An authenticated transfer consumes its key even if approval or storage fails.
    del file_keys[key_id]

    if contact.file_reception == FileReceptionMode.REJECT_AUTOMATICALLY:
        raise SoftError(f'Alert! Discarded file from {nick} as file reception for them is disabled.',
                        window=window_list.sys_msg_win, bold=True, ts=ts)

    try:
        file_dc = decompress(file_pt.pt_bytes, max_size_mb=settings.max_decompress_size_mb)
    except zlib.error:
        raise SoftError(f'Error: Failed to decompress file from {nick}.')

    try:
        file_name = padded_bytes_to_str(file_dc[:FieldLength.PADDED_UTF32_STR])
    except UnicodeError:
        raise SoftError(f'Error: Name of file from {nick} had an invalid encoding.')

    if not file_name.isprintable() or not file_name or '/' in file_name:
        raise SoftError(f'Error: Name of file from {nick} was invalid.')

    stored_data = file_dc[FieldLength.PADDED_UTF32_STR:]
    receive_contact_file(ts, contact, nick, file_name, stored_data, window_list,
                         use_active_window=bool(settings.traffic_masking))
