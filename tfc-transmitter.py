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

from src.gui.transmitter.application_shell.transmitter_entrypoint import run_transmitter_program


def transmitter_program() -> int:
    """TFC Transmitter Program.

    Transmitter Program acts as the message input window element
    of your typical messaging application. It encrypts messages
    and files that it sends to contacts via the Relay Program,
    and it also reads commands from user that it forwards to the
    user's Receiver Program in encrypted state. The Relay Program
    is also controlled using Transmitter Program's (unencrypted)
    commands.
    """
    return run_transmitter_program()


if __name__ == '__main__':
    raise SystemExit(transmitter_program())
