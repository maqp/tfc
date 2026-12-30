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

---

Declare the Stem 1.8.2 API used by TFC; extend this subset as callers need it.
"""

from collections.abc import Callable, Mapping
from subprocess import Popen


def launch_tor_with_config(config             : Mapping[str, str | list[str]],
                           tor_cmd            : str                          = ...,
                           completion_percent : int                          = ...,
                           init_msg_handler   : Callable[[str], None] | None = ...,
                           timeout            : float                 | None = ...,
                           take_ownership     : bool                         = ...,
                           close_output       : bool                         = ...,
                           ) -> Popen[bytes]:
    """Launch Tor with a temporary configuration file."""
    ...
