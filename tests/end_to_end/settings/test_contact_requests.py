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

from concurrent.futures import ThreadPoolExecutor
from threading import Event

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from tests.end_to_end.common.e2e_settings import HTTP_REQUEST_TIMEOUT_SECONDS, REPEAT_REQUEST_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import wait_for_profile_route
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User


def requester_address(seed: int) -> str:
    """Give each request probe its own TFC account."""
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    return OnionPublicKeyContact(key.public_key()).onion_address


class TestContactRequests(unittest.TestCase):
    """Apply incoming contact-request policy through the GUI and real HTTP server."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice and Bob installations with their original settings."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def send_contact_request(self, address: str, requester: str) -> None:
        """Submit an incoming request through the destination profile's HTTP service."""
        connection = http.client.HTTPConnection('127.0.0.1', self.session.router.port,
                                                timeout=HTTP_REQUEST_TIMEOUT_SECONDS)
        try:
            connection.request('GET', f'/contact_request/{requester}', headers={'Host': f'{address}.onion'})
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read().decode(), 'OK')
        finally:
            connection.close()

    def save_contact_request_setting(self,
                                     side    : User,
                                     *,
                                     enabled : bool,
                                     ) -> None:
        """Save Allow contact requests in Transmitter and wait for Relay to report it."""
        session = self.session
        run_action(session, side, 'open_settings_dialog')
        run_action(session, side, 'edit_bool_setting', setting='allow_contact_requests', enabled=enabled)
        run_action(session, side, 'save_settings_changes')
        run_action(session, side, 'check_contact_request_setting', enabled=enabled)

    def test_enable_and_disable_incoming_contact_requests(self) -> None:
        """Hide refused requests and display allowed requests after Relay receives the setting."""
        session   = self.session
        requester = requester_address(0x42)
        for side in session.sides:
            address = json.loads((session.shared / f'{side}.address.json').read_text(encoding='utf-8'))['address']
            for enabled in (False, True):
                with self.subTest(installation=side, allow_contact_requests=enabled):
                    self.save_contact_request_setting(side, enabled=enabled)
                    self.send_contact_request(address, requester)
                    run_action(session, side, 'check_contact_request_card', value=requester, enabled=enabled)

    def test_turning_contact_requests_off_and_on_applies_while_requests_keep_arriving(self) -> None:
        """Keep sending requests during both settings saves and check fresh senders against each policy."""
        session   = self.session
        address   = self.open_contact_requests('Main')
        requester = requester_address(0x43)
        stop      = Event()
        received  = Event()

        def keep_sending() -> None:
            """Send repeat requests while the receiving user changes settings."""
            while not stop.is_set():
                self.send_contact_request(address, requester)
                received.set()
                stop.wait(0.02)

        self.save_contact_request_setting(User.Alice, enabled=True)
        with ThreadPoolExecutor(max_workers=1) as sender:
            traffic = sender.submit(keep_sending)
            try:
                self.assertTrue(received.wait(REPEAT_REQUEST_TIMEOUT_SECONDS), 'Repeat requests did not reach Relay')
                run_action(session, User.Alice, 'check_contact_request_card',
                           profile='Main', value=requester, enabled=True)
                for enabled, seed in ((False, 0x44), (True, 0x45)):
                    with self.subTest(allow_contact_requests=enabled):
                        self.save_contact_request_setting(User.Alice, enabled=enabled)
                        probe = requester_address(seed)
                        self.send_contact_request(address, probe)
                        run_action(session, User.Alice, 'check_contact_request_card',
                                   profile='Main', value=probe, enabled=enabled)
                        received.clear()
                        self.assertTrue(received.wait(REPEAT_REQUEST_TIMEOUT_SECONDS),
                                        'Repeat requests stopped during the settings change')
            finally:
                stop.set()
                traffic.result(timeout=REPEAT_REQUEST_TIMEOUT_SECONDS)

    def open_contact_requests(self, profile: str) -> str:
        """Open Alice's Contact Requests for the named profile and return its account."""
        kind   = 'address' if profile == 'Main' else f'ordering_{profile}'
        record = read_record(self.session.shared / f'alice.{kind}.json')
        if record is None:
            raise AssertionError(f'Missing Relay address for {profile}')
        address = record['address']
        run_action(self.session, User.Alice, 'open_relay_contact_requests', value=address)
        wait_for_profile_route(self.session, address, online=True)
        return address

    def test_deleting_a_contact_request_stays_deleted_only_on_that_profile_after_reopening(self) -> None:
        """Delete Main's request, reopen TFC, and accept a fresh request for Main again."""
        session   = self.session
        requester = requester_address(0x46)
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        for profile in ('Work', 'Main'):
            self.send_contact_request(self.open_contact_requests(profile), requester)
            run_action(session, User.Alice, 'check_contact_request_card', profile=profile, value=requester, enabled=True)
        run_action(session, User.Alice, 'delete_relay_contact_request', value=requester)

        session.restart()
        self.open_contact_requests('Work')
        run_action(session, User.Alice, 'check_contact_request_card', profile='Work', value=requester, enabled=True)
        main = self.open_contact_requests('Main')
        run_action(session, User.Alice, 'check_contact_request_card', profile='Main', value=requester, enabled=False)
        self.send_contact_request(main, requester)
        run_action(session, User.Alice, 'check_contact_request_card', profile='Main', value=requester, enabled=True)

    def test_a_contact_can_request_again_after_i_delete_their_request(self) -> None:
        """See the same sender's request return after deleting it on Work without reopening Relay."""
        session   = self.session
        requester = requester_address(0x47)
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        for profile in ('Main', 'Work'):
            self.send_contact_request(self.open_contact_requests(profile), requester)
            run_action(session, User.Alice, 'check_contact_request_card', profile=profile, value=requester, enabled=True)
        run_action(session, User.Alice, 'delete_relay_contact_request', value=requester)
        self.open_contact_requests('Main')
        run_action(session, User.Alice, 'check_contact_request_card', profile='Main', value=requester, enabled=True)

        work = self.open_contact_requests('Work')
        self.send_contact_request(work, requester)
        another_requester = requester_address(0x48)
        self.send_contact_request(work, another_requester)
        run_action(session, User.Alice, 'check_contact_request_card',
                   profile='Work', value=another_requester, enabled=True)
        run_action(session, User.Alice, 'check_contact_request_card', profile='Work', value=requester, enabled=True)


if __name__ == '__main__':
    unittest.main()
