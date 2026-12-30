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

import os
import time

from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING

import nacl.exceptions

from src.common.crypto.pt_ct import PassthroughFilePT
from src.common.exceptions import SoftError, ValidationError
from src.common.utils.io import ensure_private_dir
from src.datagrams.tx_rx.passthrough_file import deserialize_passthrough_file, unpack_passthrough_file

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_settings import Settings
    from src.datagrams.tx_rx.passthrough_file import DatagramFilePassthrough
    from src.gui.receiver.backend_and_state.window_state import RxWindow, WindowList


def receive_passthrough_datagram(queues       : 'RxQueue',
                                 window       : 'RxWindow',
                                 settings     : 'Settings',
                                 local_key_db : 'LocalKeyDB',
                                 datagram     : 'DatagramFilePassthrough',
                                 ) -> None:
    """Authenticate a Passthrough datagram, then unpack and save its file."""
    try:
        ratchet_offset = local_key_db.auth_and_decrypt_header(datagram.ct_header)
        packed_file    = local_key_db.decrypt_passthrough_file(datagram.file_ct, ratchet_offset)
    except (nacl.exceptions.CryptoError, ValidationError) as error:
        raise SoftError('Warning! Received Passthrough file failed authentication.', window=window) from error

    # Reset Receiver's fallback auto-lock timer only after authenticating the datagram.
    settings.last_user_activity = time.monotonic()

    try:
        plaintext = unpack_passthrough_file(packed_file, settings.max_decompress_size_mb)
    except (SoftError, ValidationError) as error:
        raise SoftError(f'Unable to unpack Passthrough file: {error}', window=window) from error

    _save_passthrough_file(queues, window, plaintext)


def receive_passthrough_file(ser_cmd     : 'SerializedCommand',
                             window_list : 'WindowList',
                             queues      : 'RxQueue',
                             ) -> None:
    """Save a file received as an authenticated Passthrough command."""
    plaintext = PassthroughFilePT(ser_cmd.command_bytes)
    _save_passthrough_file(queues, window_list.sys_msg_win, plaintext)


def _save_passthrough_file(queues    : 'RxQueue',
                           window    : 'RxWindow',
                           plaintext : PassthroughFilePT,
                           ) -> None:
    """Store the authenticated file and request that Receiver open its directory."""
    try:
        file_name, file_data = deserialize_passthrough_file(plaintext)

        directory = Path.home() / 'tfc' / 'from_source_computer'
        _store_passthrough_copy(directory, file_name, file_data)
    except (OSError, ValidationError) as error:
        raise SoftError(f'Unable to save Passthrough file: {error}', window=window) from error

    queues.receiver_passthrough_directories.put(str(directory))


def _store_passthrough_copy(directory : Path,
                            file_name : str,
                            file_data : bytes,
                            ) -> None:
    """Publish a complete private copy without overwriting another file."""
    ensure_private_dir(str(directory))
    with NamedTemporaryFile(dir=directory, prefix='.passthrough-') as temp_file:
        temp_file.write(file_data)
        temp_file.flush()
        os.fsync(temp_file.fileno())

        # A hard link publishes the complete file atomically and cannot overwrite a name.
        target_name = file_name
        suffix      = 0
        while True:
            try:
                (directory / target_name).hardlink_to(temp_file.name)
            except FileExistsError:
                target_name = f'{file_name}.{suffix}'
                suffix     += 1
            else:
                break
