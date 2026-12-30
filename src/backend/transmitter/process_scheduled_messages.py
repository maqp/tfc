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

from queue import Empty, Full
from time import time
from typing import Optional as O, TYPE_CHECKING

if TYPE_CHECKING:
    from multiprocessing.queues import Queue


WALL_CLOCK_CHECK_INTERVAL = 1.0


def process_scheduled_messages(deadline_updates  : 'Queue[O[int]]',
                               due_notifications : 'Queue[bool]',
                               next_send_at      : O[int],
                               ) -> None:
    """\
    Wake Transmitter when its earliest persisted schedule is due.

    The worker receives only deadlines. The backend owns the encrypted store and
    checks the current conversation before queueing the message.
    """
    while True:
        # Poll the wall clock so clock adjustments can move an upcoming send.
        deadline     = next_send_at
        wait_seconds = None
        if deadline is not None:
            seconds_until_send = deadline - time()
            wait_seconds       = min(WALL_CLOCK_CHECK_INTERVAL, max(0.0, seconds_until_send))
        try:
            next_send_at = deadline_updates.get(timeout=wait_seconds)
            continue
        except Empty:
            pass

        if deadline is None or time() < deadline:
            continue

        try:
            due_notifications.put_nowait(True)
        except Full:
            pass  # One pending wakeup is enough to check every due message.

        try:
            next_send_at = deadline_updates.get(timeout=WALL_CLOCK_CHECK_INTERVAL)
        except Empty:
            pass  # Retry when the backend could not send a due message yet.
