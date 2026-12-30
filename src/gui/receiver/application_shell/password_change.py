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

import threading

from dataclasses import dataclass
from typing import Optional as O

from PySide6.QtCore import QObject, Signal

from src.database.db_masterkey import MasterKey
from src.database.rekeying import RekeyingError
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend


@dataclass(frozen=True, slots=True)
class ReceiverPasswordChangeFailure:
    """Backend state available after a Receiver password-change failure."""
    message    : str
    master_key : MasterKey
    backend    : O[ReceiverBackend]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverMasterPasswordChangeFlow(QObject):
    """Rekey Receiver databases without blocking the Qt event loop."""
    completed = Signal(object, object)
    failed    = Signal(object)
    progress  = Signal(str)

    RECOVERABLE_ERRORS = (OSError, RuntimeError, SystemExit, ValueError)

    def __init__(self, parent: O[QObject] = None) -> None:
        """Create an idle Receiver password-change flow."""
        super().__init__(parent)
        self._thread: O[threading.Thread] = None

    @property
    def running(self) -> bool:
        """Return whether a Receiver password change is in progress."""
        return self._thread is not None

    def start(self,
              backend          : ReceiverBackend,
              current_password : str,
              new_password     : str,
              ) -> bool:
        """Start one Receiver password change when the flow is idle."""
        if self.running:
            return False

        worker      = self._change_receiver_master_password_in_background
        worker_args = (backend, current_password, new_password)
        thread      = threading.Thread(target = worker,
                                       args   = worker_args,
                                       daemon = True)
        self._thread = thread
        thread.start()

        return True

    def finish(self) -> None:
        """Mark a delivered password-change result as handled by the GUI."""
        self._thread = None

    def _change_receiver_master_password_in_background(self,
                                                       backend          : ReceiverBackend,
                                                       current_password : str,
                                                       new_password     : str,
                                                       ) -> None:
        """Pause Receiver output, rekey its databases, and resume with the new key."""
        output_paused = False
        try:
            self.progress.emit('Pausing Receiver database worker...')
            backend.pause_receiver_output()
            output_paused = True

            self.progress.emit('Loading latest Receiver database state...')
            backend.reload_database_state(include_local_key=True)
            backend.change_receiver_master_password(current_password,
                                                    new_password,
                                                    self.progress.emit)

            self.progress.emit('Resuming Receiver database worker...')
            backend.resume_receiver_output()
        except self.RECOVERABLE_ERRORS as error:
            failure = self._recover_from_password_change_failure(
                backend, error, output_paused
            )
            self.failed.emit(failure)
            return
        self.completed.emit(backend.master_key, backend)

    def _recover_from_password_change_failure(self,
                                              backend       : ReceiverBackend,
                                              error         : BaseException,
                                              output_paused : bool,
                                              ) -> ReceiverPasswordChangeFailure:
        """Resume paused output and describe the recoverable backend state."""
        message = self._error_message(error)
        if isinstance(error, RekeyingError):
            backend.stop_processes()
            return ReceiverPasswordChangeFailure(message, backend.master_key, None)

        if output_paused:
            try:
                backend.resume_receiver_output()
            except self.RECOVERABLE_ERRORS as resume_error:
                resume_message = self._error_message(resume_error)
                return ReceiverPasswordChangeFailure(
                    f'{message}; output resume failed: {resume_message}',
                    backend.master_key,
                    None,
                )

        return ReceiverPasswordChangeFailure(message    = message,
                                             master_key = backend.master_key,
                                             backend    = backend)

    @staticmethod
    def _error_message(error: BaseException) -> str:
        """Return a stable user-facing summary of a background failure."""
        error_name = error.__class__.__name__
        return f'{error_name}: {error}' if str(error) else error_name
