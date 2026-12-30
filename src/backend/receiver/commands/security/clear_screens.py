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

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.gui.receiver.backend_and_state.window_state import WindowList


def clear_screen_command(queues: 'O[RxQueue]' = None) -> None:
    """Clear Receiver screen and notify GUI to deselect the active conversation."""
    if queues is not None:
        queues.receiver_screen_clear.put(True)


def reset_screen(ser_cmd     : 'SerializedCommand',
                 window_list : 'WindowList',
                 queues      : 'O[RxQueue]' = None,
                 ) -> None:
    """Reset window specified by the Transmitter Program."""
    window_uid = WindowUID(ser_cmd.command_bytes)
    window     = window_list.get_or_create_window(window_uid)

    window.clear_message_log()
    if queues is not None:
        queues.receiver_screen_resets.put(window_uid.raw_bytes)
