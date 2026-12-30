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
import unittest

from pathlib import Path

from src.backend.relay.delivery_receipt import FIRST_DELETE_TOKEN
from src.common.statics import BufferFileDir
from tests.end_to_end.common.e2e_settings import HTTP_PROBE_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import probe_profile_root, probe_token, wait_for_relay_buffers
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestContactReadding(unittest.TestCase):
    """Remove the saved Main friendship and establish fresh keys for the same accounts."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and capture their original scoped contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_group_contact', which=peer)
            run_action(self.session, side, 'capture_contact_keys')
            run_action(self.session, side, 'check_nonempty_profile')

    def test_removing_and_readding_a_contact_starts_a_fresh_conversation(self) -> None:
        """Remove saved and queued traffic and re-add the same contact with fresh keys."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
            run_action(session, side, 'edit_recipient_policies', method='save',
                       whisper=side == User.Alice, expiry=side == User.Bob, deletion=side == User.Alice)
            run_action(session, side, 'open_settings_dialog')
            for setting in ('respect_whisper_msg_by_default', 'respect_self_destruct_msg_by_default', 'del_msg_on_request'):
                run_action(session, side, 'edit_bool_setting', setting=setting, enabled=False)
            run_action(session, side, 'save_settings_changes')

        saved = 'Alice message saved before removing Bob'
        run_action(session, User.Alice, 'send_message', text=saved)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=saved)
        alice = read_record(session.shared / 'alice.address.json')
        assert alice is not None
        address = alice['address']
        token   = self.observed_message_token(address)
        root    = probe_profile_root(session, address)
        with session.router.lock:
            port = session.router.routes[address]
        for endpoint in ('messages', 'files'):
            self.assertGreater(probe_token(port, token, endpoint), 0,
                               'Bob did not have authenticated access before removal')

        delayed = 'Bob message held from the conversation display before removal'
        run_action(session, User.Alice, 'pause_receiver_conversation_refresh')
        run_action(session, User.Bob, 'send_message', text=delayed)
        run_action(session, User.Alice, 'delay_receiver_message', text=delayed)
        run_action(session, User.Alice, 'check_saved_message', text=delayed)

        session.router.set_outage(True)
        buffered_messages = {side: f'{side.capitalize()} message queued before contact removal' for side in session.sides}
        buffered_files    = {side: f'{side.capitalize()} attachment queued before contact removal.bin' for side in session.sides}
        for side in session.sides:
            run_action(session, side, 'send_message', text=buffered_messages[side])
            run_action(session, side, 'send_file', file_name=buffered_files[side])
            wait_for_relay_buffers(session, side)

        run_action(session, User.Alice, 'remove_contact', method='gui')
        wait_for_relay_buffers(session, User.Alice, pending=False)
        run_action(session, User.Alice, 'check_delayed_receiver_message_discarded')
        session.router.set_outage(False)
        rejected = 'Bob message while Alice has removed him'
        run_action(session, User.Bob, 'send_message', text=rejected)
        run_action(session, User.Bob, 'check_peer_presence', online=False)
        run_action(session, User.Alice, 'check_removed_contact', text=rejected)
        self.assertTrue(probe_profile_root(session, address) == root, 'Removing Bob changed Alice’s public profile')
        for endpoint in ('messages', 'files'):
            with self.subTest(revoked_endpoint=endpoint):
                self.assertEqual(probe_token(port, token, endpoint), 0,
                                 'Bob retained protected Relay access after Alice removed him')

        session.router.set_outage(True)
        run_action(session, User.Bob, 'remove_contact', method='command')
        wait_for_relay_buffers(session, User.Bob, pending=False)
        session.router.set_outage(False)
        session.restart()
        for side in session.sides:
            run_action(session, side, 'check_removed_contact', text=rejected if side == User.Alice else '')
            for kind in ('fingerprint', 'readded'):
                (session.shared / f'{side}.{kind}.json').unlink(missing_ok=True)
        alice_id = session.send(User.Alice, 'start_readd_contact')
        bob_id   = session.send(User.Bob, 'start_readd_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)

        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
            run_action(session, side, 'check_contact_keys', method='fresh')
            run_action(session, side, 'check_recipient_policies', whisper=False, expiry=False, deletion=False)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} to {recipient} after re-adding with fresh keys'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
            file_name = f'{sender}-after-contact-readding.bin'
            run_action(session, recipient, 'watch_incoming_file')
            run_action(session, sender, 'send_file', file_name=file_name)
            run_action(session, recipient, 'check_file', file_name=file_name)
        missing = [saved, delayed, rejected, *buffered_messages.values()]
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'load_history', method='command',
                       keep=f'{side} to {peer} after re-adding with fresh keys', missing=missing)
            run_action(session, side, 'check_file_cancelled', file_name=buffered_files[peer])
        run_action(session, User.Alice, 'check_conversation_view',
                   keep='alice to bob after re-adding with fresh keys', missing=missing)

    def test_relay_rejects_the_wrong_contact_token_and_hides_tokens_when_a_download_fails(self) -> None:
        """Deliver to Bob, fail a download without exposing his token, then resume delivery."""
        session = self.session
        text    = 'Alice message before a Relay request error'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

        alice = read_record(session.shared / 'alice.address.json')
        assert alice is not None
        address = alice['address']
        token   = self.observed_message_token(address)
        with session.router.lock:
            port = session.router.routes[address]

        wrong_token = ('1' if token[0] == '0' else '0') + token[1:]
        for endpoint in ('messages', 'files'):
            with self.subTest(endpoint=endpoint):
                self.assertGreater(probe_token(port, token, endpoint), 0,
                                   'The contact could not authenticate before the fault')
                self.assertEqual(probe_token(port, wrong_token, endpoint), 0,
                                 'A mismatched token opened a protected endpoint')

        # Block the buffer with a regular file so the download fails after authentication.
        buffer = session.working_dirs[User.Alice] / BufferFileDir.RELAY_BUF_OUTGOING_MESSAGES
        backup = buffer.with_suffix('.backup')
        buffer.rename(backup)
        try:
            buffer.touch()
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=HTTP_PROBE_TIMEOUT_SECONDS)
            try:
                connection.request('GET', f'/{token}/messages/{FIRST_DELETE_TOKEN.hex()}')
                response = connection.getresponse()
                body     = response.read()
                self.assertEqual(response.status, 500)
                self.assertFalse(token.encode() in body, 'Relay exposed the bearer token in its error response')
            finally:
                connection.close()
        finally:
            buffer.unlink(missing_ok=True)
            backup.rename(buffer)

        log = Path(session.logs[User.Alice][-1].name).read_text(encoding='utf-8')
        self.assertTrue('Request failed: endpoint=message_get status=500 error=NotADirectoryError' in log,
                        'Relay did not log a diagnostic for the failed download')
        self.assertFalse(token in log, 'Relay exposed the bearer token in its log')

        text = 'Alice message after a Relay request error'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def observed_message_token(self, address: str) -> str:
        """Find the accepted token Bob used for Alice's baseline message without printing it."""
        trace = self.session.root / 'router.log'
        for line in reversed(trace.read_text().splitlines()):
            fields = line.split()
            if (len(fields) == 5 and fields[:2] == ['get', address[:8]]
                    and '/messages/' in fields[2] and fields[3] == '200' and int(fields[4]) > 0):
                return fields[2].split('/')[1]
        self.fail('Bob never authenticated to Alice’s message endpoint')


if __name__ == '__main__':
    unittest.main()
