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

import threading
import unittest

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.backend.relay.local_e2e_tor import LocalE2EOnionServiceManager, LocalE2ESession
from src.backend.relay.onion_service_manager import OnionServiceSpec
from src.backend.relay.process_onion_service import Tor
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.types_custom import IntPortNumberFlask
from tests.end_to_end.common.e2e_settings import WORKER_JOIN_TIMEOUT_SECONDS
from tests.end_to_end.common.local_tor_router import LocalTorRouter


class LocalTorRouterTestCase(unittest.TestCase):
    """Publish two independent HTTP servers through the local onion router."""

    router   : LocalTorRouter
    manager  : LocalE2EOnionServiceManager
    session  : LocalE2ESession
    addresses : list[str]

    def setUp(self) -> None:
        """Register fresh Alice/Bob onion profiles and clean up every server after the test."""
        self.router = LocalTorRouter()
        self.addCleanup(self.router.close)
        tor = Tor()
        self.addCleanup(tor.stop)
        servers: list[ThreadingHTTPServer] = []
        for reply in (b'alice', b'bob'):
            class Handler(BaseHTTPRequestHandler):
                """Return one server's identity, redirecting requests that need a slash."""

                body = reply

                # noinspection PyPep8Naming,HttpUrlsUsage
                def do_GET(self) -> None:
                    """Return this profile's identity or its same-onion redirect."""
                    if self.path == '/needs-slash':
                        self.send_response(308)
                        self.send_header('Location', f"http://{self.headers['Host']}/needs-slash/")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(self.body)))
                    self.end_headers()
                    self.wfile.write(self.body)

                # noinspection PyShadowingBuiltins
                def log_message(self, format: str, *args: object) -> None:
                    """Keep local HTTP requests out of test output."""
                    _ = format, args

            server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, timeout=WORKER_JOIN_TIMEOUT_SECONDS)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            servers.append(server)

        tor.connect(e2e_test_port_number=self.router.port)
        if tor.controller is None:
            raise AssertionError('Local Tor controller did not connect')
        self.manager = LocalE2EOnionServiceManager(tor.controller)
        self.addCleanup(self.manager.shutdown)
        self.addresses = []
        for server in servers:
            spec = OnionServiceSpec(OnionServicePrivateKey(), IntPortNumberFlask(server.server_port))
            self.addresses.append(self.manager.register(spec))
            self.manager.bring_online(spec.onion_address)

        self.session = LocalE2ESession(self.router.port)
        self.addCleanup(self.session.close)
