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

from PySide6.QtWidgets import QStackedWidget

if TYPE_CHECKING:
    from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
    from src.gui.receiver.local_key_setup.local_key_page import LocalKeySetupPage
    from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow


class ReceiverLocalKeySetupFlow:
    """Opens, cancels, aborts, and completes the local-key setup page."""
    _backend                : O['ReceiverBackend']
    _stack                  : QStackedWidget
    _local_key_page         : 'LocalKeySetupPage'
    _conversation_page      : 'ReceiverMainWindow'
    _local_key_setup_active : bool

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _initialize_local_key_setup_flow(self) -> None:
        """Initialize local-key workflow state and connect its page transitions."""
        self._local_key_setup_active = False
        self._local_key_page.completed.connect(self._complete_local_key_setup_page)
        self._local_key_page.cancelled.connect(self._cancel_local_key_setup_page)

    def _open_local_key_setup_if_needed(self) -> None:
        """Show the Receiver local-key setup page for pending local-key packets."""
        if self._backend is None or self._local_key_setup_active:
            return

        if not self._backend.cache_pending_local_key_datagrams():
            return

        self._local_key_setup_active = True
        self._stack.setCurrentWidget(self._local_key_page)
        self._local_key_page.start_setup(self._backend, allow_cancel=self._backend.has_local_key)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _cancel_local_key_setup_page(self) -> None:
        """Return to conversations after cancelling replacement local-key setup."""
        self._local_key_setup_active = False
        self._show_conversation_page_after_local_key_setup()

    def _complete_local_key_setup_page(self) -> None:
        """Return to conversations after local-key setup completes."""
        if not self._local_key_setup_active:
            return

        self._local_key_setup_active = False
        self._show_conversation_page_after_local_key_setup()

    def _show_conversation_page_after_local_key_setup(self) -> None:
        """Restore and refresh the conversation page after setup ends."""
        self._stack.setCurrentWidget(self._conversation_page)
        self._conversation_page.refresh_conversations()

    def _abort_local_key_setup_page(self, *, return_to_conversation: bool = False) -> None:
        """Abort the active local-key setup page."""
        if not self._local_key_setup_active:
            return

        self._local_key_page.abort()
        self._local_key_setup_active = False
        if return_to_conversation:
            self._stack.setCurrentWidget(self._conversation_page)
