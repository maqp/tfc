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

from src.gui.receiver.application_shell.receiver_entrypoint import run_receiver_program


def receiver_program() -> int:
    """TFC Receiver Program.

    Receiver Program acts as the conversation window component
    of your typical messaging application. It receives encrypted
    messages and files from the Transmitter program of contacts.

    It also receives commands and duplicates of sent messages from
    the user's Transmitter Program, routed through the Relay Program.
    """
    return run_receiver_program()


if __name__ == '__main__':
    raise SystemExit(receiver_program())
