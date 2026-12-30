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
import unittest

from collections import Counter
from typing import Optional as O

from src.backend.relay.delivery_receipt import verify_delivery_response
from src.common.exceptions import SoftError
from src.common.statics import DatagramHeader
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import deliver_file, wait_for_profile_route, wait_for_relay_buffers
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestProfileOnlineIsolation(unittest.TestCase):
    """Take one real profile offline while its sibling keeps exchanging messages and files."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and create their independent Private friendship."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        session = self.session
        # A delivery wait can outlast the default inactivity timeout.
        for side in session.sides:
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_numeric_setting', setting='auto_lock_timeout', value=0)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'check_setting_owner', setting='auto_lock_timeout', which='receiver', value=0)

        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'create_profile_from_contact')
        run_action(session, User.Bob, 'create_bob_profile')
        alice_id = session.send(User.Alice, 'start_dedicated_contact')
        bob_id   = session.send(User.Bob, 'start_dedicated_contact')
        session.wait_result(User.Alice, alice_id)
        session.wait_result(User.Bob, bob_id)
        for profile in ('main', 'private'):
            self.select_contacts(profile)
            for side in session.sides:
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_take_one_profile_offline_without_hiding_other_profiles(self) -> None:
        """Queue real traffic, use the sibling route, then recover both manual shutdown and a lost publication."""
        session = self.session
        for owner, profile, sibling in ((User.Bob, 'private', 'main'), (User.Alice, 'main', 'private')):
            try:
                # The next phase needs the two working routes restored by this phase.
                self.exercise_offline_profile(owner, profile, sibling)
            except AssertionError as error:
                error.add_note(f'While testing {owner} taking {profile} offline with {sibling} as the sibling route.')
                raise

        # A lost onion publication must recover through the visible Reconnect All control.
        self.select_contacts('private')
        bob_private = self.address(User.Bob, 'private')
        session.router.interrupt_route(bob_private)
        self.assertFalse(session.router.has_route(bob_private))
        self.assertTrue(session.router.has_route(self.address(User.Bob, 'main')))
        queued = 'Alice Private message queued through a lost Bob publication'
        run_action(session, User.Alice, 'send_message', text=queued)
        run_action(session, User.Bob, 'reconnect_relay')
        for profile in ('main', 'private'):
            wait_for_profile_route(session, self.address(User.Bob, profile), online=True)
        run_action(session, User.Bob, 'check_message', text=queued, direction=MsgDir.Incoming)
        self.exchange_route('private', 'after-relay-reconnect')

    def exercise_offline_profile(self,
                                 owner   : User,
                                 profile : str,
                                 sibling : str,
                                 ) -> None:
        """Check the sibling route and restore the offline profile before the next phase."""
        session = self.session
        peer    = User.Alice if owner == User.Bob else User.Bob
        address = self.address(owner, profile)
        self.select_contacts(profile)
        run_action(session, owner, 'set_profile_online', profile=profile, online=False)
        wait_for_profile_route(session, address, online=False)
        run_action(session, peer, 'check_peer_presence', online=False)
        for side, other in ((owner, sibling), (peer, 'main'), (peer, 'private')):
            self.assertTrue(session.router.has_route(self.address(side, other)), f'{side} {other} went offline')

        queued    = f'{peer} queued while {owner} {profile} is offline'
        file_name = f'{peer}-queued-while-{owner}-{profile}-offline.bin'
        run_action(session, peer, 'send_message', text=queued)
        run_action(session, peer, 'send_file', file_name=file_name)
        wait_for_relay_buffers(session, peer)
        self.exchange_route(sibling, f'{owner}-{profile}-offline')
        run_action(session, owner, 'check_message_absent', text=queued)
        run_action(session, owner, 'check_file_cancelled', file_name=file_name)
        self.assertFalse(session.router.has_route(address), 'Sibling traffic republished the offline profile')

        self.select_contacts(profile)
        run_action(session, owner, 'watch_incoming_file')
        run_action(session, owner, 'set_profile_online', profile=profile, online=True)
        wait_for_profile_route(session, address, online=True)
        run_action(session, peer, 'check_peer_presence', online=True)
        run_action(session, owner, 'check_message', text=queued, direction=MsgDir.Incoming)
        run_action(session, owner, 'check_file', file_name=file_name)
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=queued)
        self.exchange_route(profile, f'{owner}-{profile}-restored')

    def address(self,
                side    : User,
                profile : str,
                ) -> str:
        """Read the original or dedicated profile account from its handoff."""
        record = 'address' if profile == 'main' else 'dedicated_address'
        return str(json.loads((self.session.shared / f'{side}.{record}.json').read_text(encoding='utf-8'))['address'])

    def select_contacts(self, profile: str) -> None:
        """Select the requested contact pair on both endpoints of both installations."""
        for side in self.session.sides:
            run_action(self.session, side, 'select_history_contact', which=profile)

    def exchange_route(
            self,
            profile : str,
            marker  : str,
            ) -> None:
        """Deliver logged messages and byte-checked attachments in both directions."""
        session = self.session
        self.select_contacts(profile)
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} to {receiver} on {profile}: {marker}'
            self.exchange_message(sender, receiver, profile, text)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
            deliver_file(session, sender, receiver, f'{sender}-{profile}-{marker}.bin')

    def exchange_message(self,
                         sender   : User,
                         receiver : User,
                         profile  : str,
                         text     : str,
                         ) -> None:
        """Check live delivery and report the sender's polled batches on failure."""
        session          = self.session
        router           = session.router
        sender_address   = self.address(sender, profile)
        receiver_address = self.address(receiver, profile)
        previous_filter  = router.filter_response

        replies : Counter[str] = Counter()
        batches : set[str]     = set()

        def observe_reply(address : str,
                          path    : str,
                          body    : bytes,
                          ) -> O[bytes]:
            """Count verified message batches and their acknowledgements without logging tokens."""
            endpoint, _, token = path.rpartition('/')
            if address == sender_address and endpoint.endswith('/messages'):
                with router.lock:
                    replies['HTTP 200'] += 1
                    try:
                        payload, receipt = verify_delivery_response(body)
                    except SoftError:
                        replies['empty or invalid'] += 1
                    else:
                        if token in batches:
                            replies['acknowledgements'] += 1
                        if any(line.startswith(DatagramHeader.MESSAGE) for line in payload.split(b'\n')):
                            replies['with message packets'] += 1
                            batches.add(receipt.hex())

            return body if previous_filter is None else previous_filter(address, path, body)

        router.filter_response = observe_reply
        try:
            run_action(session, sender, 'send_message', text=text)
            run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
        except AssertionError as error:
            sender_published   = router.has_route(sender_address)
            receiver_published = router.has_route(receiver_address)
            error.add_note(f'{text}. Published routes were {sender}={sender_published}, '
                           f'{receiver}={receiver_published}.')
            with router.lock:
                error.add_note(f'{sender} {profile} message polls: {replies["HTTP 200"]} HTTP 200 responses, '
                               f'{replies["empty or invalid"]} empty or invalid, '
                               f'{replies["with message packets"]} with message packets in {len(batches)} batches, '
                               f'{replies["acknowledgements"]} acknowledging a message batch.')
            raise
        finally:
            router.filter_response = previous_filter


if __name__ == '__main__':
    unittest.main()
