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

import json
import time
import unittest

from pathlib import Path

from src.common.statics import BufferFileDir, BufferFileName
from tests.end_to_end.common.e2e_settings import NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.blocking_checks import wait_for_profile_route
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestOfflineMessageDelivery(unittest.TestCase):
    """Keep real encrypted Relay buffers until the offline contact explicitly returns online."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob with logging enabled for both directions of the queued delivery."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)
        for side in self.session.sides:
            text = f'{side} online control before queue'
            run_action(self.session, side, 'send_message', text=text)
            for viewer in self.session.sides:
                run_action(self.session, viewer, 'check_saved_message', text=text)

    def test_deliver_waiting_messages_when_contact_returns_online(self) -> None:
        """Withdraw each actual profile route, retain two undelivered ciphertexts, then deliver once in order."""
        session = self.session
        for receiver, sender in ((User.Bob, User.Alice), (User.Alice, User.Bob)):
            with self.subTest(offline_user=receiver):
                address        = json.loads((session.shared / f'{receiver}.address.json').read_text(encoding='utf-8'))['address']
                sender_address = json.loads((session.shared / f'{sender}.address.json').read_text(encoding='utf-8'))['address']
                # An existing download can outlive shutdown; prevent it from consuming the queued packets.
                session.router.set_outage(True)
                run_action(session, receiver, 'set_profile_online', profile='main', online=False)
                wait_for_profile_route(session, address, online=False)
                run_action(session, sender, 'check_peer_presence', online=False)
                self.assertTrue(session.router.has_route(sender_address))

                directory = session.working_dirs[sender] / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
                previous  = set(directory.rglob(f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.*'))
                messages  = [f'{sender} queued message {index} while {receiver} is offline' for index in range(2)]
                for text in messages:
                    run_action(session, sender, 'send_message', text=text)
                self.wait_for_buffers(directory, previous, messages)
                for text in messages:
                    run_action(session, receiver, 'check_message_absent', text=text)
                self.assertFalse(session.router.has_route(address))
                run_action(session, receiver, 'set_profile_online', profile='main', online=True)
                wait_for_profile_route(session, address, online=True)
                session.router.set_outage(False)
                run_action(session, sender, 'check_peer_presence', online=True)
                for text in messages:
                    run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                    for side in session.sides:
                        run_action(session, side, 'check_saved_message', text=text)
                run_action(session, receiver, 'load_history', method='command',
                           keep=f'{receiver} online control before queue', order=messages)

    def wait_for_buffers(
            self,
            directory : Path,
            previous  : set[Path],
            messages  : list[str],
            ) -> None:
        """Require newly stored, nonempty ciphertexts without exposing the queued plaintext."""
        deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            self.session.check_workers()
            paths = set(directory.rglob(f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.*')) - previous
            if len(paths) >= len(messages):
                for path in paths:
                    ciphertext = path.read_bytes()
                    self.assertTrue(ciphertext)
                    for text in messages:
                        self.assertNotIn(text.encode(), ciphertext)
                return
            time.sleep(0.1)
        self.fail('Relay did not retain the queued message ciphertexts while the recipient was offline')


if __name__ == '__main__':
    unittest.main()
