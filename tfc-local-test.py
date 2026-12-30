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

from src.gui.local_testing.local_testing import run_local_test_gui


def local_test_program() -> int:
    """Run the Transmitter, Receiver, and Relay GUIs in local-testing mode.

    Local testing mode
        * Does NOT provide endpoint security!
        * Simulates an entire endpoint on a single device
        * Is intended to test and develop the system.
    """
    return run_local_test_gui()


if __name__ == '__main__':
    raise SystemExit(local_test_program())
