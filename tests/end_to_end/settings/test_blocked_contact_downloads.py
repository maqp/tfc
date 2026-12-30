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
import os
import time
import unittest

from unittest.mock import patch

from src.backend.relay.delivery_receipt import FIRST_DELETE_TOKEN
from src.common.statics import BufferFileDir, BufferFileName
from tests.end_to_end.common.e2e_settings import HTTP_PROBE_TIMEOUT_SECONDS, NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import deliver_file, wait_for_relay_buffers
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestBlockedContactDownloads(unittest.TestCase):
    """Stop a blocked Relay client while the peer continues polling real buffered servers."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore only Alice/Bob so router requests identify the two tested clients unambiguously."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_stop_relay_downloads_from_blocked_contact(self) -> None:
        """Retain buffered peer traffic without fetch attempts and receive it only after explicit unblocking."""
        session  = self.session
        original = 'bob original before blocking incoming delivery'
        edited   = 'bob queued edit during blocking café 東京 🙂'
        pending  = 'bob queued message during blocking'
        held     = 'alice buffered message before blocking'
        run_action(session, User.Bob, 'send_message', text=original)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=original)
            run_action(session, side, 'watch_incoming_file')
        alice = json.loads((session.shared / 'alice.address.json').read_text(encoding='utf-8'))['address']
        bob   = json.loads((session.shared / 'bob.address.json').read_text(encoding='utf-8'))['address']

        trace_path = session.root / 'router.log'

        # Keep the accepted token private; assertions expose only response lengths.
        token = ''
        for line in trace_path.read_text(encoding='utf-8').splitlines():
            fields = line.split()
            if (len(fields) == 5 and fields[:2] == ['get', alice[:8]]
                    and '/messages/' in fields[2] and fields[3] == '200' and int(fields[4]) > 0):
                token = fields[2].split('/')[1]
        self.assertTrue(token, 'No authenticated message fetch preceded blocking')
        with session.router.lock:
            alice_port = session.router.routes[alice]
        self.assertGreater(self.probe_token(alice_port, token, 'messages'), 0,
                           'The observed token must be accepted before blocking')

        # Hold real ciphertext on both servers before observing the blocked client's absence.
        session.router.set_outage(True)
        run_action(session, User.Alice, 'send_message', text=held)
        run_action(session, User.Alice, 'send_file', file_name='alice-buffered-before-block.bin')
        self.wait_for_relay_buffers(User.Alice)
        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        run_action(session, User.Bob, 'edit_message', text=original, keep=edited)
        run_action(session, User.Bob, 'send_message', text=pending)
        run_action(session, User.Bob, 'send_file', file_name='bob-buffered-during-block.bin')
        self.wait_for_relay_buffers(User.Bob)
        trace_start = trace_path.stat().st_size
        session.router.set_outage(False)

        # Ongoing peer polling proves the router stayed live while the blocked client stopped.
        deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
        started  = time.monotonic()
        while True:
            session.check_workers()
            with trace_path.open(encoding='utf-8') as trace:
                trace.seek(trace_start)
                requests = [line.split() for line in trace.read().splitlines()]

            peer_messages = 0
            peer_files    = 0
            for fields in requests:
                if len(fields) < 3:
                    continue
                path = fields[2].rsplit('/', 1)[0]
                if (fields[0] in ('get', 'miss', 'fail', 'closed') and fields[1] == bob[:8]
                        and path.endswith(('/messages', '/files'))):
                    self.fail('The blocked Relay client attempted to fetch peer messages or files')
                if len(fields) == 5 and fields[:2] == ['get', alice[:8]] and fields[3:] == ['200', '0']:
                    peer_messages += int(path.endswith('/messages'))
                    peer_files    += int(path.endswith('/files'))
            if peer_messages >= 3 and peer_files >= 3 and time.monotonic() - started >= 3:
                break
            if time.monotonic() >= deadline:
                self.fail('The unblocked peer did not keep polling the revoked message/file routes')
            time.sleep(0.1)
        for endpoint in ('messages', 'files'):
            with self.subTest(revoked_endpoint=endpoint):
                self.assertEqual(self.probe_token(alice_port, token, endpoint), 0,
                                 'A revoked token exposed buffered data or authenticated padding')
        self.wait_for_relay_buffers(User.Alice)
        self.wait_for_relay_buffers(User.Bob)
        run_action(session, User.Alice, 'check_blocked_incoming', text=original, keep=edited,
                   missing=pending, file_name='bob-buffered-during-block.bin')
        run_action(session, User.Bob, 'check_message_absent', text=held)
        run_action(session, User.Bob, 'check_file_cancelled', file_name='alice-buffered-before-block.bin')

        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        for side, texts in ((User.Alice, (edited, pending)), (User.Bob, (held,))):
            for text in texts:
                run_action(session, side, 'check_saved_message', text=text)
        run_action(session, User.Alice, 'check_file', file_name='bob-buffered-during-block.bin')
        run_action(session, User.Bob, 'check_file', file_name='alice-buffered-before-block.bin')
        for sender, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} after Relay download blocking and unblocking'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, peer, 'check_message', text=text, direction=MsgDir.Incoming)
            file_name = f'{sender}-fresh-after-download-restore.bin'
            run_action(session, peer, 'watch_incoming_file')
            check_id = session.send(peer, 'check_file', file_name=file_name)
            run_action(session, sender, 'send_file', file_name=file_name)
            session.wait_result(peer, check_id)

    @staticmethod
    def probe_token(
            port     : int,
            token    : str,
            endpoint : str,
            ) -> int:
        """Probe the real server without adding observer requests to the client-polling trace."""
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=HTTP_PROBE_TIMEOUT_SECONDS)
        try:
            connection.request('GET', f'/{token}/{endpoint}/{FIRST_DELETE_TOKEN.hex()}')
            response = connection.getresponse()
            size     = len(response.read())
            if response.status != 200:
                raise AssertionError('The token probe did not reach the live Relay endpoint')
            return size
        finally:
            connection.close()

    def wait_for_relay_buffers(self, side: User) -> None:
        """Require actual encrypted message and file buffers before checking denied downloads."""
        session  = self.session
        deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
        working  = session.working_dirs[side]
        while time.monotonic() < deadline:
            session.check_workers()
            messages = list((working / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES).rglob(
                f'{BufferFileName.RELAY_BUF_OUTGOING_MESSAGE}.*'))
            files = list((working / BufferFileDir.RELAY_BUF_OUTGOING_FILES).rglob(
                f'{BufferFileName.RELAY_BUF_OUTGOING_FILE}.*'))
            if messages and files:
                return
            time.sleep(0.1)
        self.fail(f'{side}: Relay did not retain the pending message and file ciphertext')


class TestBlockingWhileReceiving(unittest.TestCase):
    """Block a contact after their traffic has already reached Receiver."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Open Alice's and Bob's conversation with file reception and logging enabled for Alice."""
        with patch.dict(os.environ, {'TFC_E2E_PAUSE_RECEIVER_CONTACT_TRAFFIC': '1'}):
            self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        session = self.session
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Alice, 'save_contact_option', setting='file_reception', enabled=True)

    def test_blocking_a_contact_discards_messages_and_files_already_waiting_in_receiver(self) -> None:
        """Discard pending Receiver traffic and accept fresh messages and files after Unblock Contact."""
        session = self.session

        original  = 'Bob message received before blocking'
        edited    = 'Bob edit waiting in Receiver before blocking'
        pending   = 'Bob message waiting in Receiver before blocking'
        file_name = 'Attachment waiting in Receiver before blocking.bin'

        pause_messages = session.shared / 'alice.pause_messages'
        pause_files    = session.shared / 'alice.pause_files'

        run_action(session, User.Bob, 'send_message', text=original)
        run_action(session, User.Alice, 'check_saved_message', text=original)
        pause_messages.touch()
        pause_files.touch()
        run_action(session, User.Bob, 'edit_message', text=original, keep=edited)
        run_action(session, User.Bob, 'send_message', text=pending)
        run_action(session, User.Bob, 'send_file', file_name=file_name)
        run_action(session, User.Alice, 'check_receiver_contact_traffic_queued', enabled=True)
        # Relay must finish delivery so unblocking cannot download another copy.
        wait_for_relay_buffers(session, User.Bob, pending=False)

        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        pause_messages.unlink()
        pause_files.unlink()
        run_action(session, User.Alice, 'check_receiver_contact_traffic_queued', enabled=False)
        run_action(session, User.Alice, 'check_blocked_incoming', text=original, keep=edited,
                   missing=pending, file_name=file_name)

        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=False, value='apply')
        fresh = 'Bob message received after unblocking'
        run_action(session, User.Bob, 'send_message', text=fresh)
        run_action(session, User.Alice, 'check_message', text=fresh, direction=MsgDir.Incoming)
        reply = 'Alice reply after unblocking'
        run_action(session, User.Alice, 'send_message', text=reply)
        run_action(session, User.Bob, 'check_message', text=reply, direction=MsgDir.Incoming)
        deliver_file(session, User.Bob, User.Alice, 'Fresh attachment after unblocking.bin')
        for text in (edited, pending):
            run_action(session, User.Alice, 'check_message_absent', text=text)
        run_action(session, User.Alice, 'check_file_cancelled', file_name=file_name)
        run_action(session, User.Alice, 'load_history', method='button', keep=reply,
                   order=[original, fresh], missing=[edited, pending])

    def test_blocking_a_contact_discards_a_waiting_file_even_after_its_key_arrives(self) -> None:
        """Discard an attachment still waiting in Receiver when its sender is blocked."""
        session    = self.session
        pause_file = session.shared / 'alice.pause_files'
        file_name  = 'Attachment waiting after its key arrived.bin'
        pause_file.touch()

        run_action(session, User.Bob, 'send_file', file_name=file_name)
        run_action(session, User.Alice, 'wait_for_file_decryption_key', nick='Bob')
        run_action(session, User.Alice, 'check_receiver_contact_traffic_queued', setting='files', enabled=True)
        wait_for_relay_buffers(session, User.Bob, pending=False)

        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        pause_file.unlink()
        run_action(session, User.Alice, 'check_receiver_contact_traffic_queued', setting='files', enabled=False)
        received = session.working_dirs[User.Alice] / 'external_files' / 'received_files'
        self.assertFalse(any(received.rglob(f'{file_name}.*')),
                         'Receiver saved the waiting attachment after its sender was blocked')
        run_action(session, User.Alice, 'check_file_cancelled', file_name=file_name)


if __name__ == '__main__':
    unittest.main()
