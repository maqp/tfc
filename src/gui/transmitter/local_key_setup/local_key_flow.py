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

from PySide6.QtWidgets import QStackedWidget

from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.common import saved_gui_accent_color
from src.gui.transmitter.local_key_setup.local_key_page import LocalKeyPage


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                       Backend-bound local-key setup                       │
# └───────────────────────────────────────────────────────────────────────────┘

class LocalKeySetupStartup:
    """Required first local-key exchange after initial Relay setup."""

    def __init__(self,
                 stack : QStackedWidget,
                 page  : LocalKeyPage,
                 ) -> None:
        """Store the page stack and local-key setup page."""
        self._stack : QStackedWidget = stack
        self._page  : LocalKeyPage   = page

    def start(self, backend: TransmitterBackend) -> None:
        """Show local-key setup for the required first exchange."""
        # Apply the saved presentation state before beginning the mandatory exchange.
        self._page.set_accent_color(saved_gui_accent_color())
        self._stack.setCurrentWidget(self._page)
        self._page.start_exchange(backend)


class LocalKeySetupReplacement:
    """Menu-driven local-key replacement with cancellation support."""

    def __init__(self,
                 stack : QStackedWidget,
                 page  : LocalKeyPage,
                 ) -> None:
        """Store the page stack and local-key setup page."""
        self._stack : QStackedWidget = stack
        self._page  : LocalKeyPage   = page

    def start(self, backend: TransmitterBackend) -> None:
        """Show cancellable local-key replacement setup."""
        # Apply the saved presentation state before beginning the optional replacement.
        self._page.set_accent_color(saved_gui_accent_color())
        self._stack.setCurrentWidget(self._page)
        self._page.start_exchange(backend, allow_cancel=True)
