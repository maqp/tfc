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

import time
import unittest

from base64 import b85decode, b85encode
from collections import Counter
from collections.abc import Callable
from typing import Literal, Optional as O

from src.backend.relay.delivery_receipt import DELIVERY_OVERHEAD, FIRST_DELETE_TOKEN, verify_delivery_response
from src.common.statics import BufferFileDir, BufferFileName, DatagramHeader
from tests.end_to_end.common.e2e_settings import NETWORK_RECOVERY_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import deliver_file
from tests.end_to_end.common.file_steps import FILE_BYTES
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestRelayDeliveryAcknowledgements(unittest.TestCase):
    """Recover direct deliveries over the real Relay endpoints after local HTTP faults."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Open Alice and Bob's existing contact and verify their route is ready."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)

        greeting = 'Alice is ready to send through Relay'
        run_action(self.session, User.Alice, 'send_message', text=greeting)
        run_action(self.session, User.Bob, 'check_message', text=greeting, direction=MsgDir.Incoming)

    def test_receiving_a_message_after_relay_retries_shows_one_copy(self) -> None:
        """Deliver one complete message after response faults, reopening, and lost acknowledgements."""
        self.check_delivery('messages', reopen=True)

    def test_receiving_a_file_after_relay_retries_saves_one_copy_without_warning(self) -> None:
        """Deliver the exact file once and quietly retry damaged downloads."""
        run_action(self.session, User.Bob, 'save_contact_option', setting='file_reception', enabled=True)
        self.check_delivery('files', reopen=False)

    def test_reopening_tfc_loses_the_pending_attachment_and_allows_new_files(self) -> None:
        """Discard the in-memory file key on restart and receive a fresh attachment."""
        run_action(self.session, User.Bob, 'save_contact_option', setting='file_reception', enabled=True)
        self.check_delivery('files', reopen=True)

    def check_delivery(self,
                       endpoint : Literal['messages', 'files'],
                       *,
                       reopen   : bool,
                       ) -> None:
        """Fault Alice's real Relay response and Bob's acknowledgements for one delivery."""
        session = self.session
        router  = session.router

        sender = read_record(session.shared / 'alice.address.json')
        assert sender is not None
        sender_address = sender['address']

        is_file = endpoint == 'files'

        directory = BufferFileDir.RELAY_BUF_OUTGOING_FILES  if is_file else BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
        prefix    = BufferFileName.RELAY_BUF_OUTGOING_FILE  if is_file else BufferFileName.RELAY_BUF_OUTGOING_MESSAGE
        header    = DatagramHeader.FILE                     if is_file else DatagramHeader.MESSAGE

        buffer_dir = session.working_dirs[User.Alice] / directory
        pattern    = f'{prefix}.*'
        before     = set(buffer_dir.rglob(pattern))
        received   = session.working_dirs[User.Bob] / 'external_files' / 'received_files'
        text       = 'One complete message after Relay retries'
        file_name  = 'Relay retry attachment.bin'

        responses : Counter[str]     = Counter()
        pending   : dict[str, bytes] = {}

        fault          = 'interrupted'
        previous_token = ''
        dropped        = 0
        advanced_early = False

        def filter_response(address : str,
                            path    : str,
                            body    : bytes,
                            ) -> O[bytes]:
            """Interrupt the exchange or damage the HTTP body for the same pending batch."""
            nonlocal previous_token

            route, _, request_token = path.rpartition('/')
            if address != sender_address or not route.endswith(f'/{endpoint}'):
                return body

            with router.lock:
                if not pending and body.startswith(header):
                    _, token = verify_delivery_response(body)
                    pending[token.hex()] = body
                    previous_token = request_token
                if body not in pending.values():
                    return body

                responses[fault] += 1
                if fault == 'interrupted':
                    return None
                if fault == 'truncated':
                    # Keep an HTTP-complete body so Relay checks the delivery itself.
                    return body[:DELIVERY_OVERHEAD - 1] if is_file else body.partition(b'\n')[0] + b'\n'
                if fault == 'invalid Base85 trailer':
                    return body[:-1] + b':'  # Outside the Base85 alphabet.
                if fault == 'invalid trailer checksum':
                    trailer = b85decode(body[-DELIVERY_OVERHEAD:])
                    damaged = trailer[:-1] + bytes((trailer[-1] ^ 1,))
                    return body[:-DELIVERY_OVERHEAD] + b85encode(damaged)
                if fault == 'corrupted':
                    return body[:1] + bytes((body[1] ^ 1,)) + body[2:]
                return body

        def drop_request(address: str, path: str) -> bool:
            """Lose Bob's actual acknowledgement before it reaches Alice's Relay."""
            nonlocal dropped, advanced_early

            route, _, token = path.rpartition('/')
            with router.lock:
                if address != sender_address or not route.endswith(f'/{endpoint}') or not pending:
                    return False
                # A restarted Relay can begin polling with the token that acknowledges nothing.
                if fault != 'intact' and token not in (previous_token, FIRST_DELETE_TOKEN.hex()):
                    advanced_early = True
                if token not in pending:
                    return False
                dropped += 1
                return True

        def check_bob_has_nothing() -> None:
            """Keep unverified content out of Receiver and retry notices out of Relay."""
            if is_file:
                run_action(session, User.Bob, 'check_file_cancelled', file_name=file_name)
                run_action(session, User.Bob, 'check_relay_file_retry_is_quiet')
            else:
                run_action(session, User.Bob, 'check_message_absent', text=text)

        router.filter_response = filter_response
        router.drop_request    = drop_request
        if is_file:
            if not reopen:
                run_action(session, User.Bob, 'watch_incoming_file')
            run_action(session, User.Alice, 'send_file', file_name=file_name)
        else:
            run_action(session, User.Alice, 'send_message', text=text)

        self.wait_for(lambda: responses['interrupted'] >= 2, 'Relay did not retry the interrupted response')
        buffered = {path: path.read_bytes() for path in buffer_dir.rglob(pattern) if path not in before}
        self.assertTrue(buffered, 'Sending did not leave ciphertext in the unacknowledged Relay buffer')
        check_bob_has_nothing()

        for damage in ('truncated', 'invalid Base85 trailer', 'invalid trailer checksum', 'corrupted'):
            with router.lock:
                fault = damage
            self.wait_for(lambda: responses[damage] >= 2, f'Relay did not retry the {damage} response')
            check_bob_has_nothing()
            with router.lock:
                self.assertFalse(advanced_early, f'Bob advanced the acknowledgement after a {damage} response')

        if reopen:
            if is_file:
                run_action(session, User.Bob, 'wait_for_file_decryption_key', nick='Alice')
            # Relaunch both ends while the same pending batch still cannot be verified.
            session.restart()
            run_action(session, User.Bob, 'select_group_contact', which=User.Alice)
            with router.lock:
                responses.clear()
            self.wait_for(lambda: responses['corrupted'] >= 2, 'Reopening did not restore the exact pending response')
            check_bob_has_nothing()

        with router.lock:
            self.assertFalse(advanced_early, 'Bob advanced the acknowledgement before receiving the response intact')
            self.assertEqual(dropped, 0, 'Bob acknowledged a response before receiving it intact')
            fault = 'intact'
        self.wait_for(lambda: dropped >= 2, 'Bob did not retry the lost delivery acknowledgement')
        for path, ciphertext in buffered.items():
            self.assertTrue(path.is_file() and path.read_bytes() == ciphertext,
                            'Alice lost or changed buffered ciphertext before acknowledgement')

        router.drop_request    = None
        router.filter_response = None
        self.wait_for(lambda: all(not path.exists() for path in buffered),
                      'Alice did not clear the acknowledged buffer')
        if is_file:
            run_action(session, User.Bob, 'check_relay_file_retry_is_quiet')
            if reopen:
                run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
                # Finish a later delivery before checking that the old key is gone.
                deliver_file(session, User.Alice, User.Bob, 'Attachment sent after reopening.bin')
                run_action(session, User.Bob, 'check_file_cancelled', file_name=file_name)
                return

            run_action(session, User.Bob, 'check_file', file_name=file_name)
            copies = list(received.rglob(f'{file_name}.*'))
            self.assertEqual(len(copies), 1, 'Receiver did not save exactly one copy of the retried file')
            self.assertEqual(copies[0].read_bytes(), FILE_BYTES)
            run_action(session, User.Bob, 'open_received_file_link', file_name=file_name)
        else:
            run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def wait_for(self, condition: Callable[[], bool], failure: str) -> None:
        """Wait for the live router and Relay workers to reach the requested state."""
        deadline = time.monotonic() + NETWORK_RECOVERY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            self.session.check_workers()
            with self.session.router.lock:
                if condition():
                    return
            time.sleep(0.1)
        self.fail(failure)


if __name__ == '__main__':
    unittest.main()
