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

import typing


class ControllerError(Exception):
    """Report a Tor control-protocol failure."""


class SocketError(ControllerError):
    """Report a Tor control-socket failure."""


class SocketClosed(SocketError):
    """Report closure of the Tor control socket."""


# Stem constructs these string-valued enum namespaces dynamically.
@typing.type_check_only
class _CircPurpose:
    """Describe circuit-purpose values consumed by TFC."""
    GENERAL          : str
    HS_SERVICE_INTRO : str
    HS_SERVICE_REND  : str
    HS_CLIENT_REND   : str


@typing.type_check_only
class _CircStatus:
    """Describe circuit-status values consumed by TFC."""
    BUILT  : str
    FAILED : str


@typing.type_check_only
class _HiddenServiceState:
    """Describe hidden-service circuit states consumed by TFC."""
    HSSR_JOINED      : str
    HSCR_JOINED      : str
    HSSI_ESTABLISHED : str


CircPurpose        : _CircPurpose
CircStatus         : _CircStatus
HiddenServiceState : _HiddenServiceState
