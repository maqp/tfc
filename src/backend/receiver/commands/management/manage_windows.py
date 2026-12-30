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

from typing import Optional as O, TYPE_CHECKING

from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CryptoVarLength
from src.common.utils.validators import validate_bytes

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.gui.receiver.backend_and_state.window_state import WindowList


def win_select(ser_cmd     : 'SerializedCommand',
               window_list : 'WindowList',
               queues      : 'O[RxQueue]' = None
               ) -> None:
    """Select window specified by the Transmitter Program."""
    window_uid = WindowUID(ser_cmd.command_bytes)

    window_list.set_active_rx_window(window_uid, notify_gui=queues is None)
    if queues is not None:
        queues.receiver_window_selection.put(window_uid.raw_bytes)


def clear_confirmation_code(ser_cmd     : 'SerializedCommand',
                            window_list : 'WindowList',
                            queues      : 'RxQueue',
                            ) -> None:
    """Clear the confirmed contact's code in Receiver backend and GUI state."""
    try:
        validate_bytes(ser_cmd.command_bytes, is_length=CryptoVarLength.BLAKE2_DIGEST)
    except ValidationError as exc:
        raise SoftError('Invalid window ID for confirmation.', output=False) from exc

    window_uid = WindowUID(ser_cmd.command_bytes)
    try:
        window_list.contact_list.get_contact_by_window_uid(window_uid)
    except KeyError as exc:
        raise SoftError('Unknown contact window for confirmation.', output=False) from exc

    window = window_list.get_or_create_window(window_uid)
    window.clear_confirmation_code()
    queues.receiver_confirmation_code_clears.put(window_uid.raw_bytes)
