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

from collections.abc import Iterator
from contextlib import contextmanager

from src.common.statics import DataDir
from tests.end_to_end.common.e2e_settings import NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.blocking_checks import deliver_file, wait_for_relay_buffers
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import exchange_messages
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestProfileMigrationRestart(unittest.TestCase):
    """Resume requests and queued user traffic while Bob and David move to Alice's new profile."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable saved messages and attachments on both moving friendships."""
        self.session = load_test_users(self)
        for peer in (User.Bob, User.David):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(self.session, side, 'select_migration_contact', which=target, profile='old')
                run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)
            exchange_messages(self.session, User.Alice, peer, 'before migration restart')

    def test_restart_during_profile_move_and_receive_messages_and_files_after_confirmation(self) -> None:
        """Restart before acceptance and with replies/traffic queued, then release traffic only after confirmation."""
        session = self.session
        run_action(session, User.Alice, 'request_profile_migration', peers=[User.Bob, User.David])
        for peer in (User.Bob, User.David):
            run_action(session, peer, 'select_migration_contact', which=User.Alice, profile='old')
            run_action(session, peer, 'check_migration_request')
        with self.peer_routes_offline():
            self.restart_installations()
            for peer in (User.Bob, User.David):
                run_action(session, peer, 'select_migration_contact', which=User.Alice, profile='old')
                run_action(session, peer, 'check_migration_request')

        # Only the destination's migration-only route may fetch these responses.
        peers = {json.loads((session.shared / f'{peer}.address.json').read_text())['address'] for peer in (User.Bob, User.David)}

        def drop_source_downloads(address: str, path: str) -> bool:
            """Interrupt ordinary message polling while the destination fetches the replies."""
            return address in peers and '/messages/' in path

        session.router.drop_request = drop_source_downloads
        try:
            for peer in (User.Bob, User.David):
                run_action(session, peer, 'select_migration_contact', which=User.Alice, profile='old')
                run_action(session, peer, 'accept_migration_address')
                run_action(session, peer, 'send_message', text=f'{peer} queued before migration confirmation')
                run_action(session, peer, 'send_file', file_name=f'{peer}-before-migration-confirmation.bin')
                wait_for_relay_buffers(session, peer)
                self.check_pending_traffic(peer)
                run_action(session, User.Alice, 'check_migration_response')
        finally:
            session.router.drop_request = None

        with self.peer_routes_offline():
            self.restart_installations()
            for peer in (User.Bob, User.David):
                run_action(session, User.Alice, 'select_migration_contact', which=peer, profile='old')
                run_action(session, User.Alice, 'check_migration_response', method='restored')

        for peer in (User.Bob, User.David):
            run_action(session, peer, 'select_migration_contact', which=User.Alice, profile='new')
            with self.subTest(peer=peer, stage='pending traffic after restart'):
                self.check_pending_traffic(peer)
                run_action(session, User.Alice, 'watch_incoming_file')
                method = 'wrong-codes' if peer == User.Bob else ''
                run_action(session, User.Alice, 'complete_profile_migration', method=method, which=User.David)
                text = f'{peer} queued before migration confirmation'
                run_action(session, User.Alice, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, User.Alice, 'check_file', file_name=f'{peer}-before-migration-confirmation.bin')
                for side in (User.Alice, peer):
                    run_action(session, side, 'check_saved_message', text=text)
            with self.subTest(peer=peer, stage='fresh traffic after confirmation'):
                exchange_messages(session, User.Alice, peer, 'after migration restarts', migrated=True)
                for sender, recipient in ((User.Alice, peer), (peer, User.Alice)):
                    deliver_file(session, sender, recipient, f'{sender}-{recipient}-after-migration-restarts.bin')
        run_action(session, User.Alice, 'check_migration_contacts', peers=[User.Bob, User.David], members=[User.Chuck])
        run_action(session, User.Chuck, 'check_migration_unseen')

        self.restart_installations()
        exchange_messages(session, User.Alice, User.Bob, 'after reopening the completed migration', migrated=True)
        for side in session.sides:
            run_action(session, side, 'check_migration_cards_closed')

    @contextmanager
    def peer_routes_offline(self) -> Iterator[None]:
        """Prevent peer redelivery from standing in for restored Relay cards."""
        self.session.router.set_outage(True)
        try:
            yield
        finally:
            self.session.router.set_outage(False)

    def restart_installations(self) -> None:
        """Record exact profile identities and reopen the same four saved installations."""
        for side in self.session.sides:
            run_action(self.session, side, 'capture_migration_restart')
        self.session.restart()

    def check_pending_traffic(self, peer: str) -> None:
        """Observe real migration-only downloads before rejecting premature message or file delivery."""
        session = self.session
        run_action(session, User.Alice, 'select_migration_contact', which=peer, profile='old')
        address = json.loads((session.shared / f'{peer}.address.json').read_text(encoding='utf-8'))['address']

        trace_path  = session.root / 'router.log'
        trace_start = trace_path.stat().st_size
        deadline    = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
        while True:
            session.check_workers()
            with trace_path.open(encoding='utf-8') as trace:
                trace.seek(trace_start)
                requests = [line.split() for line in trace.read().splitlines()]
            replies = [fields for fields in requests if len(fields) == 5 and fields[:2] == ['get', address[:8]]
                       and fields[2].rsplit('/', 2)[-2] == 'migration_responses'
                       and fields[3] == '200' and int(fields[4]) > 0]
            if len(replies) >= 2:
                break
            if time.monotonic() >= deadline:
                self.fail('Destination profile did not fetch authenticated migration-only responses')
            time.sleep(0.2)
        run_action(session, User.Alice, 'check_message_absent', text=f'{peer} queued before migration confirmation')
        received = session.working_dirs[User.Alice] / DataDir.RECEIVED_FILES
        self.assertFalse(any(received.rglob(f'{peer}-before-migration-confirmation.bin*')),
                         'A pending migration downloaded the user attachment before confirmation')


if __name__ == '__main__':
    unittest.main()
