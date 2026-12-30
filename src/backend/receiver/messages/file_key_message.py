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

import base64

from typing import TYPE_CHECKING

from src.common.crypto.keys.keys_symmetric import MulticastFileKey
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, KeyLength, Origin
from src.common.types_custom import BytesAssembledMessage
from src.common.utils.strings import separate_header

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.entities.nick import Nick
    from src.common.types_compound import FileKeyDict


MAX_PENDING_FILE_KEYS_PER_CONTACT = 256
MAX_PENDING_FILE_KEYS_TOTAL       = 4_096


def process_file_key_message(assembled : BytesAssembledMessage,
                             contact   : 'Contact',
                             origin    : Origin,
                             file_keys : 'FileKeyDict'
                             ) -> 'Nick':
    """Process received file key delivery message."""
    if origin == Origin.USER:
        raise SoftError('File key message from the user.', output=False)

    if len(assembled) != CompoundFieldLength.ENCODED_FILE_KEY_LENGTH:
        raise SoftError('Error: Received an invalid file key message.')

    try:
        decoded = base64.b85decode(assembled)
    except ValueError:
        raise SoftError('Error: Received an invalid file key message.')

    ct_hash, file_key_bytes = separate_header(decoded, CryptoVarLength.BLAKE2_DIGEST)

    if len(ct_hash) != CryptoVarLength.BLAKE2_DIGEST or len(file_key_bytes) != KeyLength.SYMMETRIC_KEY:
        raise SoftError('Error: Received an invalid file key message.')

    try:
        file_key = MulticastFileKey(file_key_bytes)
    except ValidationError as error:
        raise SoftError('Error: Received an invalid file key message.') from error

    uid       = WindowUID.for_contact(contact)
    cache_key = (uid, ct_hash)
    evicted   = False

    # Fixed-size hashes and keys make count limits bound retained bytes too.
    # Keep recent keys for out-of-order files; duplicate keys need no new slot.
    if cache_key not in file_keys:
        contact_keys = [key for key in file_keys if key[0] == uid]
        if len(contact_keys) >= MAX_PENDING_FILE_KEYS_PER_CONTACT:
            file_keys.pop(contact_keys[0])
            evicted = True
        elif len(file_keys) >= MAX_PENDING_FILE_KEYS_TOTAL:
            file_keys.pop(next(iter(file_keys)))
            evicted = True

    file_keys[cache_key] = file_key

    if evicted:
        raise SoftError(f'Received file decryption key from {contact.nick}. '
                        'Warning: Discarded the oldest pending file key because the file-key cache is full.')
    nick = contact.nick

    return nick
