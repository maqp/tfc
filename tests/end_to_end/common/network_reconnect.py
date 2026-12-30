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
from typing import Optional as O


# First press after three minutes. Four presses are spaced by 30 seconds;
# the following five are spaced by two minutes. Fail two minutes after the last.
TOR_RETRY_DELAYS = (180, 30, 30, 30, 120, 120, 120, 120, 120)
TOR_SETTLE_SECONDS = 120

# Retry at three and eight minutes, then give the second attempt five minutes.
PEER_RETRY_DELAYS = (180, 300)
PEER_SETTLE_SECONDS = 300


@dataclass
class ReconnectSchedule:
    """Return one due reconnect at a time and expire after the final settle period."""

    delays: tuple[int, ...]
    settle_seconds: int
    label: str
    next_due: O[float] = None
    attempts: int = 0
    connected: bool = False

    def check(self, now: float, *, connected: bool = False) -> O[int]:
        """Return an attempt number, or raise when retries have run out."""
        if connected:
            self.connected = True
        if self.connected:
            return None
        if self.next_due is None:
            self.next_due = now + self.delays[0]
            return None
        if now < self.next_due:
            return None
        if self.attempts == len(self.delays):
            raise TimeoutError(f'{self.label} did not connect after {self.attempts} reconnects')
        self.attempts += 1
        delay = (self.delays[self.attempts]
                 if self.attempts < len(self.delays) else self.settle_seconds)
        self.next_due = now + delay
        return self.attempts
