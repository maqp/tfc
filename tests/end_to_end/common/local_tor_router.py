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
import threading

from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional as O
from urllib.parse import urlsplit

from tests.end_to_end.common.e2e_settings import HTTP_REQUEST_TIMEOUT_SECONDS, WORKER_JOIN_TIMEOUT_SECONDS


class LocalTorRouter:
    """Share profile routes between isolated Alice and Bob Relay processes."""

    def __init__(self, trace_path: O[Path] = None) -> None:
        self.routes: dict[str, int] = {}
        self.outage = False
        self.outage_requests = 0
        self.lock = threading.Lock()
        self.trace_path = trace_path

        self.drop_request    : O[Callable[[str, str], bool]]            = None
        self.filter_response : O[Callable[[str, str, bytes], O[bytes]]] = None

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), self._handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        """Return the loopback port passed to both test Relays."""
        return self.server.server_port

    def close(self) -> None:
        """Stop the router after both worker process groups have exited."""
        self.server.shutdown()
        self.thread.join(timeout=WORKER_JOIN_TIMEOUT_SECONDS)
        self.server.server_close()

    def interrupt_route(self, address: str) -> None:
        """Lose one published route until its Relay republishes it."""
        with self.lock:
            if address not in self.routes:
                raise AssertionError(f'No published route for {address[:8]}')
            del self.routes[address]
        self._trace(f'interrupted {address[:8]}')

    def has_route(self, address: str) -> bool:
        """Observe publication without sending a client request."""
        with self.lock:
            return address in self.routes

    def set_outage(self, active: bool) -> None:
        """Make every onion request fail while keeping Relay publications intact."""
        with self.lock:
            self.outage = active
        self._trace(f'outage {active}')

    def outage_hit_count(self) -> int:
        """Return requests that actually encountered the simulated outage."""
        with self.lock:
            return self.outage_requests

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        router = self
        routes = self.routes
        lock = self.lock

        class Handler(BaseHTTPRequestHandler):
            """Handle control updates and requests on the shared loopback port."""

            # noinspection PyPep8Naming
            def do_POST(self) -> None:
                """Register or remove one profile's current local Flask port."""
                if self.path != '/__e2e_route':
                    self.send_error(404)
                    return
                try:
                    size = int(self.headers.get('Content-Length', '0'))
                    record = json.loads(self.rfile.read(size))
                    address, port = record['address'], record['port']
                    if not isinstance(address, str) or len(address) != 56:
                        raise ValueError('Invalid address')
                    if port is not None and (not isinstance(port, int) or not 1 <= port <= 65535):
                        raise ValueError('Invalid port')
                except (KeyError, ValueError, TypeError, json.JSONDecodeError):
                    self.send_error(400)
                    return
                with lock:
                    if port is None:
                        routes.pop(address, None)
                    else:
                        routes[address] = port
                router._trace(f'route {address[:8]} {port}')
                self.send_response(204)
                self.end_headers()

            # noinspection PyPep8Naming
            def do_GET(self) -> None:
                """Forward an onion request to its published profile server."""
                host = self.headers.get('Host', '')
                address = host[:-6] if host.endswith('.onion') else ''
                with lock:
                    target_port = routes.get(address)
                    outage = router.outage
                    if outage:
                        router.outage_requests += 1
                if outage:
                    router._trace(f'outage get {address[:8]} {self.path}')
                    self.send_error(503, 'Tor network is unavailable')
                    return
                if target_port is None:
                    router._trace(f'miss {address[:8]} {self.path}')
                    self.send_error(503, 'Onion Address is offline')
                    return
                drop_request = router.drop_request
                if drop_request is not None and drop_request(address, self.path):
                    return

                connection = http.client.HTTPConnection('127.0.0.1', target_port, timeout=HTTP_REQUEST_TIMEOUT_SECONDS)
                try:
                    path = self.path
                    connection.request('GET', path, headers={'Host': host})
                    response = connection.getresponse()
                    body = response.read()
                    for _ in range(4):
                        if response.status not in (301, 302, 307, 308):
                            break
                        location = urlsplit(response.getheader('Location', ''))
                        if location.hostname not in (None, host):
                            break
                        path = location.path or '/'
                        if location.query:
                            path += f'?{location.query}'
                        connection.request('GET', path, headers={'Host': host})
                        response = connection.getresponse()
                        body = response.read()
                    router._trace(f'get {address[:8]} {self.path} {response.status} {len(body)}')
                    filter_response = router.filter_response
                    if filter_response is not None and response.status == 200:
                        filtered = filter_response(address, self.path, body)
                        if filtered is None:
                            return
                        body = filtered

                    self.send_response(response.status)
                    self.send_header('Content-Type', response.getheader('Content-Type', 'application/octet-stream'))
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    router._trace(f'closed {address[:8]} {self.path}')
                except (OSError, http.client.HTTPException):
                    router._trace(f'fail {address[:8]} {self.path}')
                    try:
                        self.send_error(503, 'Profile server is unavailable')
                    except OSError:
                        pass
                finally:
                    connection.close()

            # noinspection PyShadowingBuiltins
            def log_message(self, format: str, *args: object) -> None:
                """Keep polling requests out of the test output."""
                _ = format, args

        return Handler

    def _trace(self, event: str) -> None:
        """Record local network progress for failed end-to-end runs."""
        if self.trace_path is not None:
            with self.lock:
                with self.trace_path.open('a', encoding='utf-8') as output:
                    output.write(event + '\n')
