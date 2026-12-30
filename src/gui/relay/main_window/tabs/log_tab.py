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

import html

from PySide6.QtWidgets import QTextEdit

from src.backend.relay.entities import RelayLogEvent
from src.gui.common.theme.colors import TEXT_MUTED


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘


class RelayLogView(QTextEdit):
    """Render escaped Relay events in a read-only log."""

    def __init__(self) -> None:
        """Create an empty read-only Relay log."""
        super().__init__()
        self.setReadOnly(True)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def append_events(self, events: list[RelayLogEvent]) -> None:
        """Append Relay events in their backend-provided order."""
        for event in events:
            self.append(self._event_html(event))

    @staticmethod
    def _event_html(event: RelayLogEvent) -> str:
        """Return one escaped Relay event with its muted display timestamp."""
        timestamp = event.timestamp.strftime('%H:%M:%S')
        message   = html.escape(event.message)

        return f'<span style="color:{TEXT_MUTED};">{timestamp} - </span>{message}'
