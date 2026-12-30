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

import http.client
import json

from types import SimpleNamespace
from typing import Optional as O, TYPE_CHECKING, Unpack
from urllib.parse import urlsplit, urlunsplit

import requests

from src.backend.relay.onion_service_manager import MultiOnionServiceManager, OnionServiceSpec, OnionServiceStatus

if TYPE_CHECKING:
    # Match the GET annotations supplied by the pinned Requests version.
    # noinspection PyProtectedMember
    from requests._types import GetKwargs, ParamsType
    from stem.control import Controller


class LocalE2EController:
    """Provide the small Stem interface used by the Relay in loopback tests."""

    def __init__(self, port: int) -> None:
        self.port = port

        self.expected_services : dict[str, tuple[str, int]] = {}
        self.active_services   : set[str]                   = set()

    def expect_service(self, spec: OnionServiceSpec) -> None:
        """Keep the address derived from the real private key for publication."""
        self.expected_services[spec.private_key.stem_compatible_expanded_private_key] = (
            spec.onion_address, int(spec.target_port))

    def create_ephemeral_hidden_service(self,
                                        *,
                                        ports             : dict[int, int],
                                        key_type          : str,
                                        key_content       : str,
                                        await_publication : bool,
                                        ) -> SimpleNamespace:
        """Publish a profile's Flask port in the test router."""
        _ = key_type, await_publication
        address, target_port = self.expected_services[key_content]
        if ports != {80: target_port}:
            raise ValueError('Local E2E service port did not match its profile')
        self._update_route(address, target_port)
        self.active_services.add(address)
        return SimpleNamespace(service_id=address)

    def remove_ephemeral_hidden_service(self, service_id: str) -> None:
        """Make a profile unreachable when its service goes offline."""
        if service_id in self.active_services:
            self._update_route(service_id, None)
            self.active_services.discard(service_id)

    @staticmethod
    def get_circuits() -> tuple[()]:
        """Loopback requests have no Tor circuits."""
        return ()

    def close(self) -> None:
        """Let the test harness own the shared loopback router lifetime."""

    def _update_route(self, address: str, target_port: O[int]) -> None:
        body       = json.dumps({'address': address, 'port': target_port}).encode()
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            connection.request('POST', '/__e2e_route', body,
                               {'Content-Type': 'application/json'})
            response = connection.getresponse()
            response.read()
            if response.status != 204:
                raise OSError(f'Local E2E router rejected {address}: HTTP {response.status}')
        finally:
            connection.close()


class LocalE2EOnionServiceManager(MultiOnionServiceManager):
    """Register profile identities with the loopback Stem replacement."""

    _controller: LocalE2EController

    def register(self, spec: OnionServiceSpec) -> str:
        address = super().register(spec)
        self._controller.expect_service(spec)
        return address

    def reconnect(self, controller: 'Controller | LocalE2EController') -> tuple[OnionServiceStatus, ...]:
        """Teach a replacement controller the existing profile identities."""
        assert isinstance(controller, LocalE2EController)
        for spec in self._specs.values():
            controller.expect_service(spec)
        return super().reconnect(controller)


class LocalE2ESession(requests.Session):
    """Send .onion GETs to the shared loopback router by address Host header."""

    def __init__(self, port: int) -> None:
        super().__init__()
        self.port      = port
        self.trust_env = False

    # PyCharm does not retain the unpacked Requests keyword-dictionary type.
    # noinspection PyTypeChecker
    def get(self,
             url      : str | bytes,
             params   : 'ParamsType' = None,
             **kwargs : Unpack['GetKwargs'],
             ) -> requests.Response:
        """Keep each original onion Host while dialing the loopback router."""
        if isinstance(url, bytes):
            url = url.decode()

        parsed   = urlsplit(url)
        hostname = parsed.hostname
        if parsed.scheme != 'http' or hostname is None or not hostname.endswith('.onion'):
            raise requests.exceptions.ConnectionError('Local E2E transport accepts only HTTP onion URLs')
        headers           = dict(kwargs.pop('headers', {}) or {})
        headers['Host']   = parsed.netloc
        kwargs['headers'] = headers

        local_url = urlunsplit(('http', f'127.0.0.1:{self.port}', parsed.path, parsed.query, parsed.fragment))
        return super().get(local_url, params=params, **kwargs)
