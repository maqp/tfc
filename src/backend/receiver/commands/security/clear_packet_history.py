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

from typing import TYPE_CHECKING

from src.common.utils.io_replay import clear_packet_cache

if TYPE_CHECKING:
    from src.common.queues import RxQueue
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


def clear_packet_tracking_history(window_list : 'WindowList',
                                  settings    : 'Settings',
                                  queues      : 'RxQueue',
                                  ) -> None:
    """Clear Receiver packet history and caches before notifying workers and the GUI."""
    window_list.pending_contact_files.clear(queues)
    window_list.payload_buffer.clear()
    clear_packet_cache(settings.program_id)
    queues.replay_cache_clear           .put(True)
    queues.receiver_cache_clear         .put(True)
    queues.packet_tracking_history_clear.put(True)
