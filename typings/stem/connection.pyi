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


class AuthenticationFailure(Exception):
    """Report failure to authenticate a Tor control connection."""

    def __init__(self,
                 message       : str,
                 auth_response : object = ...,
                 ) -> None:
        """Store the authentication failure and optional control response."""
        ...
