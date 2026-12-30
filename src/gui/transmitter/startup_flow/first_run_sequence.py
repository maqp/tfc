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

from collections.abc import Callable

from PySide6.QtWidgets import QStackedWidget

from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.local_key_setup.local_key_flow import LocalKeySetupStartup
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.onion_service_setup.relay_setup_startup import RelaySetupStartup


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                      Backend-confirmed startup routing                    │
# └───────────────────────────────────────────────────────────────────────────┘

class FirstRunSequence:
    """Route backend startup through the required first-run setup pages."""

    def __init__(self,
                 stack             : QStackedWidget,
                 conversation_page : TransmitterMainWindow,
                 relay_setup       : RelaySetupStartup,
                 local_key_setup   : LocalKeySetupStartup,
                 show_conversation : Callable[..., None],
                 ) -> None:
        """Store first-run pages and navigation callbacks."""
        self._stack             : QStackedWidget        = stack
        self._conversation_page : TransmitterMainWindow = conversation_page
        self._relay_setup       : RelaySetupStartup     = relay_setup
        self._local_key_setup   : LocalKeySetupStartup  = local_key_setup
        self._show_conversation : Callable[..., None]   = show_conversation

    def continue_after_backend_startup(self, backend: TransmitterBackend) -> None:
        """Continue from login after the Transmitter backend has started."""
        if backend.has_local_key and backend.is_onion_service_delivered:
            self._show_conversation()
            return

        self._relay_setup.start(backend)

    def continue_after_relay_setup(self, backend: TransmitterBackend) -> None:
        """Move from Relay setup to local key setup or conversations."""
        if backend.has_local_key:
            self._show_conversation(refresh_contacts=True)
            return

        self.start_initial_local_key_setup(backend)

    def start_initial_local_key_setup(self, backend: TransmitterBackend) -> None:
        """Show first-launch guidance before initial local-key setup."""
        self._stack.setCurrentWidget(self._conversation_page)

        def start_local_key_setup() -> None:
            """Keep the pending help callback bound to this backend session."""
            self._local_key_setup.start(backend)

        if not self._conversation_page.show_help_on_first_launch(start_local_key_setup):
            start_local_key_setup()
