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

from collections.abc import Mapping
from typing import Literal, overload, TypeVar

from stem.descriptor.router_status_entry import RouterStatusEntryV3
from stem.response.add_onion import AddOnionResponse
from stem.response.events import CircuitEvent
from stem.version import Version

_Default = TypeVar('_Default')


class Controller:
    """Declare controller operations used by Relay Program."""

    def __init__(self,
                 control_socket   : object,
                 is_authenticated : bool = ...,
                 ) -> None:
        """Wrap an existing control socket."""
        ...

    @staticmethod
    def from_port(address: str = ..., port: int | str = ...) -> Controller:
        """Connect to a Tor control port."""
        ...

    @staticmethod
    def from_socket_file(path: str = ...) -> Controller:
        """Connect to a Tor control socket."""
        ...

    def authenticate(self,
                     *args    : object,
                     **kwargs : object,
                     ) -> None:
        """Authenticate the control connection."""
        ...

    def close(self) -> None:
        """Close the control connection."""
        ...

    def get_info(self,
                 params    : str,
                 default   : str            = ...,
                 get_bytes : Literal[False] = ...,
                 ) -> str:
        """Query one text-valued GETINFO option."""
        ...

    @overload
    def get_version(self) -> Version:
        """Return Tor's version information."""
        ...

    @overload
    def get_version(self, default: _Default) -> Version | _Default:
        """Return Tor's version information or the caller's fallback."""
        ...

    @overload
    def get_circuits(self) -> list[CircuitEvent]:
        """Return Tor's current circuit events."""
        ...

    @overload
    def get_circuits(self, default: _Default) -> list[CircuitEvent] | _Default:
        """Return current circuit events or the caller's fallback."""
        ...

    @overload
    def get_network_status(self, relay: str | None = ...) -> RouterStatusEntryV3:
        """Return a relay descriptor or raise a control error."""
        ...

    @overload
    def get_network_status(self,
                           relay   : str | None,
                           default : _Default,
                           ) -> RouterStatusEntryV3 | _Default:
        """Return a relay descriptor or the caller's fallback."""
        ...

    def create_ephemeral_hidden_service(self,
                                        ports             : int | list[int] | Mapping[int, int | str],
                                        key_type          : str                             = ...,
                                        key_content       : str                             = ...,
                                        discard_key       : bool                            = ...,
                                        detached          : bool                            = ...,
                                        await_publication : bool                            = ...,
                                        timeout           : float                    | None = ...,
                                        basic_auth        : Mapping[str, str | None] | None = ...,
                                        max_streams       : int                      | None = ...,
                                        client_auth_v3    : str                      | None = ...,
                                        ) -> AddOnionResponse:
        """Publish an ephemeral Onion Service."""
        ...

    def remove_ephemeral_hidden_service(self, service_id: str) -> bool:
        """Remove an ephemeral Onion Service."""
        ...
