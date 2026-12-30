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

from tests.end_to_end.common.e2e_settings import NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice : User.Bob,
         User.Bob   : User.Alice,
         User.Chuck : User.David,
         User.David : User.Chuck}


class TestRelayReconnection(unittest.TestCase):
    """Recover waiting traffic through the real multi-profile Relay reconnect control."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create the second profile required by Reconnect All."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'create_extra_profile')
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_reconnect_relay_and_receive_waiting_messages_after_network_outage(self) -> None:
        """Keep traffic undelivered during an actual outage and recover it on both chat pairs."""
        session = self.session
        queued  = [f'{side} queued during Relay network outage' for side in session.sides]
        for sender in session.sides:
            text = f'{sender} direct control before Relay outage'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)

        hits = session.router.outage_hit_count()
        session.router.set_outage(True)
        try:
            for sender, text in zip(session.sides, queued, strict=True):
                run_action(session, sender, 'send_message', text=text)
            deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
            while session.router.outage_hit_count() == hits and time.monotonic() < deadline:
                time.sleep(0.2)
            self.assertGreater(session.router.outage_hit_count(), hits,
                               'No onion request encountered the simulated outage')
            for viewer in session.sides:
                # Each sender still sees its local copy while delivery to every remote user is blocked.
                for sender, text in zip(session.sides, queued, strict=True):
                    if sender != viewer:
                        run_action(session, viewer, 'check_message_absent', text=text)
                run_action(session, viewer, 'reconnect_relay')
        finally:
            session.router.set_outage(False)

        for side in session.sides:
            run_action(session, side, 'check_peer_presence', online=True)
        for sender, text in zip(session.sides, queued, strict=True):
            with self.subTest(sender=sender):
                run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
                for viewer in (sender, PEERS[sender]):
                    run_action(session, viewer, 'check_saved_message', text=text)
                for spectator in session.sides:
                    if spectator not in (sender, PEERS[sender]):
                        run_action(session, spectator, 'check_message_absent', text=text)

        for sender in session.sides:
            text = f'{sender} fresh direct message after Relay recovery'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            # The local copy precedes the remote message held back by the outage.
            own   = f'{sender} queued during Relay network outage'
            order = [own, f'{PEERS[sender]} queued during Relay network outage']
            run_action(session, sender, 'load_history', method='command', keep=own, order=order)


if __name__ == '__main__':
    unittest.main()
