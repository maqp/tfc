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

from src.common.launch_args import LaunchArgumentsTCB
from src.gui.common.master_key_login import MasterKeyLoginPageBase


class LoginPage(MasterKeyLoginPageBase):
    """Transmitter login page."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  Presentation and launch-profile binding                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, launch_arguments: LaunchArgumentsTCB) -> None:
        """Bind the shared login form to the exact Transmitter launch profile."""
        super().__init__(launch_arguments, 'Transmitter Program')
