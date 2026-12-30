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
import unittest

from unittest.mock import Mock, patch

import requests

from src.backend.relay.local_e2e_tor import LocalE2EController, LocalE2EOnionServiceManager, LocalE2ESession
from src.backend.relay.onion_service_manager import OnionServiceSpec
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionServicePrivateKey
from src.common.types_custom import IntPortNumberFlask
from tests.factories import nick_to_key


def service_spec() -> OnionServiceSpec:
    """Make one deterministic profile for route-publication checks."""
    return OnionServiceSpec(OnionServicePrivateKey(nick_to_key('Alice')), IntPortNumberFlask(8080))


class TestLocalE2EController(unittest.TestCase):
    """Check profile routes without opening a Tor connection."""

    def setUp(self) -> None:
        """Register one profile with the loopback Stem replacement."""
        self.controller = LocalE2EController(9876)
        self.spec = service_spec()
        self.controller.expect_service(self.spec)

    def test_publication_validates_port_and_offline_transition(self) -> None:
        """Publish only the expected Flask port and remove only active routes."""
        key = self.spec.private_key.stem_compatible_expanded_private_key
        with patch.object(self.controller, '_update_route') as update:
            with self.assertRaisesRegex(ValueError, 'did not match its profile'):
                self.controller.create_ephemeral_hidden_service(
                    ports={80: 8081}, key_type='ED25519-V3', key_content=key,
                    await_publication=True)
            update.assert_not_called()

            result = self.controller.create_ephemeral_hidden_service(
                ports={80: 8080}, key_type='ED25519-V3', key_content=key,
                await_publication=True)
            self.assertEqual(result.service_id, self.spec.onion_address)
            self.assertEqual(self.controller.active_services, {self.spec.onion_address})
            update.assert_called_once_with(self.spec.onion_address, 8080)

            self.controller.remove_ephemeral_hidden_service(self.spec.onion_address)
            self.assertEqual(self.controller.active_services, set())
            update.assert_called_with(self.spec.onion_address, None)
            self.controller.remove_ephemeral_hidden_service(self.spec.onion_address)
            self.assertEqual(update.call_count, 2)

        self.assertEqual(self.controller.get_circuits(), ())
        self.controller.close()

    def test_route_update_posts_address_and_closes_connection(self) -> None:
        """Send route changes to the harness and close the HTTP connection."""
        with patch.object(http.client, 'HTTPConnection') as create_connection:
            connection = create_connection.return_value
            response = connection.getresponse.return_value
            response.status = 204

            self.controller._update_route(self.spec.onion_address, 8080)

            create_connection.assert_called_once_with('127.0.0.1', 9876, timeout=5)
            connection.request.assert_called_once_with(
                'POST', '/__e2e_route',
                json.dumps({'address': self.spec.onion_address, 'port': 8080}).encode(),
                {'Content-Type': 'application/json'})
            response.read.assert_called_once_with()
            connection.close.assert_called_once_with()

    def test_route_update_rejects_failed_router_response(self) -> None:
        """Surface a rejected route while still closing its connection."""
        with patch.object(http.client, 'HTTPConnection') as create_connection:
            connection = create_connection.return_value
            connection.getresponse.return_value.status = 503

            with self.assertRaisesRegex(OSError, 'HTTP 503'):
                self.controller._update_route(self.spec.onion_address, None)

            connection.close.assert_called_once_with()


class TestLocalE2EOnionServiceManager(unittest.TestCase):
    """Check account registration remains coupled to the test controller."""

    def test_register_adds_expected_private_key(self) -> None:
        """Give the controller the same spec that the manager registered."""
        controller = Mock()
        manager = LocalE2EOnionServiceManager(controller)
        spec = service_spec()

        self.assertEqual(manager.register(spec), spec.onion_address)
        controller.expect_service.assert_called_once_with(spec)

    def test_reconnect_republishes_registered_profile_on_new_controller(self) -> None:
        """A replacement controller must know the existing private-key mapping."""
        first = LocalE2EController(9876)
        replacement = LocalE2EController(9876)
        manager = LocalE2EOnionServiceManager(first)
        spec = service_spec()
        manager.register(spec)
        with patch.object(first, '_update_route'), patch.object(replacement, '_update_route') as update:
            manager.bring_online(spec.onion_address)
            statuses = manager.reconnect(replacement)
        self.assertEqual(tuple(status.onion_address for status in statuses), (spec.onion_address,))
        update.assert_called_once_with(spec.onion_address, 8080)


class TestLocalE2ESession(unittest.TestCase):
    """Check onion URL rewriting without a network request."""

    # noinspection HttpUrlsUsage
    def test_get_preserves_host_query_params_and_request_options(self) -> None:
        """Dial loopback while forwarding the onion Host and caller options."""
        response = requests.Response()
        with patch.object(requests.Session, 'get', return_value=response) as parent_get:
            with LocalE2ESession(9876) as session:
                self.assertFalse(session.trust_env)
                headers = {'X-Test': 'yes'}
                result = session.get(b'http://alice.onion/path?a=1#frag',
                                     {'offset': '2'}, headers=headers, timeout=3)

            self.assertIs(result, response)
            self.assertEqual(headers, {'X-Test': 'yes'})
            parent_get.assert_called_once_with(
                'http://127.0.0.1:9876/path?a=1#frag', params={'offset': '2'},
                headers={'X-Test': 'yes', 'Host': 'alice.onion'}, timeout=3)

    # noinspection HttpUrlsUsage
    def test_get_rejects_non_onion_or_non_http_urls(self) -> None:
        """Prevent loopback from becoming a general HTTP proxy."""
        with patch.object(requests.Session, 'get') as parent_get:
            with LocalE2ESession(9876) as session:
                for url in ('https://alice.onion/', 'http://example.org/', 'http:///missing-host'):
                    with self.subTest(url=url), self.assertRaises(requests.exceptions.ConnectionError):
                        session.get(url)
            parent_get.assert_not_called()


if __name__ == '__main__':
    unittest.main()
