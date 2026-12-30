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

from src.gui.relay.application_shell.window_shell import run_relay_program


def relay_program() -> int:
    """TFC Relay Program.

    Relay program provides the connection between TFC users. The
    outbound data is made available through `Flask` web-server that
    operates behind a Tor v3 Onion Service. Contacts connect to the
    server through a `requests web-client that fetches inbound data
    from the server.
    """
    return run_relay_program()


if __name__ == '__main__':
    raise SystemExit(relay_program())
