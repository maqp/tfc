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

import inspect
import sys

from contextlib import contextmanager
from datetime import datetime
from typing import Iterator, Optional as O, Type, TYPE_CHECKING

if TYPE_CHECKING:
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import RxWindow


@contextmanager
def ignored(*exceptions: Type[BaseException]) -> Iterator[None]:
    """Ignore an exception."""
    try:
        yield
    except exceptions:
        pass


class ValidationError(Exception):
    """Exception raised when a validation fails."""
    pass


class LowOrderX448PublicKeyError(ValidationError):
    """Reject an X448 public key whose u-coordinate has low order."""
    pass


class CheckInputError(Exception):
    """Exception raised when user needs to check the input from Relay Program."""
    pass


class InvalidPassword(Exception):
    """Exception raised when a password is invalid."""
    pass


class SoftError(Exception):
    """A soft exception from which TFC can automatically recover from.

    When a SoftError is raised, TFC prints a message
    and returns to the exception handler function.
    """

    def __init__(self,
                 message        : str,
                 window         : O['RxWindow'] = None,
                 output         : bool          = True,
                 bold           : bool          = False,
                 clear_before   : bool          = False,
                 clear_after    : bool          = False,
                 clear_delay    : float         = 0.0,
                 padding_top    : int           = 1,
                 padding_bottom : int           = 1,
                 ts             : O['datetime'] = None
                 ) -> None:
        """Print return message and return to exception handler function."""
        # Prevent quickly disappearing messages from screen
        if clear_after: clear_delay = max(clear_delay, 0.5)

        super().__init__(message)
        self.message        = message
        self.output         = output
        self.bold           = bold
        self.clear_before   = clear_before
        self.clear_after    = clear_after
        self.clear_delay    = clear_delay
        self.padding_top    = padding_top
        self.padding_bottom = padding_bottom

        if window is not None:
            ts = datetime.now() if ts is None else ts
            window.add_new_system_message(ts, self.message)


def raise_if_traffic_masking(settings: 'Settings', only_if: O[bool] = None) -> None:
    """Raise exception if traffic masking is enabled.

    Some commands will reveal TFC usage on Relay program.
    This function prevents those functions from being called.
    """
    # Extra conditions that need to be true for the exception to be raised
    if only_if is not None and not only_if:
        return

    if settings.traffic_masking:
        raise SoftError('Error: Command is disabled during traffic masking.', clear_before=True)


class CriticalError(Exception):

    """A severe exception that requires TFC to gracefully exit."""
    def __init__(self, error_message: str, exit_code: int = 1) -> None:
        """A severe exception that requires TFC to gracefully exit."""
        super().__init__(error_message)
        try:
            graceful_exit(f"Critical error in function '{inspect.stack()[1][3]}':\n{error_message}",
                          clear=False, exit_code=exit_code)
        except SystemExit as error:
            # Keep the fatal reason available to GUI startup boundaries.
            raise error from self


class SerialInterfaceError(CriticalError):
    """A serial startup failure with a reason suitable for the shared GUI popup."""

    DISCONNECTED = 'Error: Serial interface is not connected.'
    OPEN_FAILED  = ('Connection to serial interface failed. '
                    'System restart may be required after installation.')


def graceful_exit(message   : str  = '',    # Exit message to print
                  clear     : bool = True,  # When False, does not clear screen before printing message
                  exit_code : int  = 0      # Value returned to parent process
                  ) -> None:
    """Display a message and exit TFC."""
    from src.common.statics import ProgramLiterals
    from src.gui.cli import clear_screen

    if clear:
        clear_screen()
    if message:
        message = '\n' + message
    message += f'\nExiting {ProgramLiterals.NAME}.\n'

    print(message)
    sys.exit(exit_code)
