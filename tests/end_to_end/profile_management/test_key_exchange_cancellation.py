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

import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.statics import MsgDir
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users


class TestKeyExchangeCancellation(unittest.TestCase):
    """Cancel authenticated key-exchange choices on existing hybrid and PSK friendships."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable saved-message and file controls on every tested route."""
        self.session = load_test_users(self)

        session = self.session
        for side in session.sides:
            for peer in session.sides:
                if peer != side:
                    run_action(session, side, 'select_group_contact', which=peer)
                    run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                    run_action(session, side, 'check_edit_logging', enabled=True)
                    run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_cancel_new_key_exchange_and_keep_messaging_with_old_keys(self) -> None:
        """Keep fingerprints and histories fixed on Cancel, then decrypt fresh messages and exact files."""
        session = self.session
        for sender in session.sides:
            for peer in session.sides:
                if peer == sender:
                    continue
                with self.subTest(sender=sender, peer=peer):
                    for side, recipient in ((sender, peer), (peer, sender)):
                        run_action(session, side, 'select_group_contact', which=recipient)
                    original = f'{sender} to {peer} before canceled key exchange'
                    run_action(session, sender, 'send_message', text=original)
                    for side in (sender, peer):
                        run_action(session, side, 'check_saved_message', text=original)
                    for viewer in session.sides:
                        run_action(session, viewer, 'capture_forwarding_baseline', profile='main', text=original,
                                   which=peer if viewer == sender else sender,
                                   direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming,
                                   count=int(viewer in (sender, peer)))
                    run_action(session, sender, 'cancel_new_key_exchange')
                    for viewer in session.sides:
                        run_action(session, viewer, 'check_forwarding_unsent')

                    for author, recipient in ((sender, peer), (peer, sender)):
                        text = f'{author} to {recipient} after {sender} cancels key exchange'
                        run_action(session, author, 'send_message', text=text)
                        run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)
                        for side in (author, recipient):
                            run_action(session, side, 'check_saved_message', text=text)
                    file_name = f'{sender}-to-{peer}-after-canceled-key-exchange.bin'
                    run_action(session, peer, 'watch_incoming_file')
                    run_action(session, sender, 'send_file', file_name=file_name)
                    run_action(session, peer, 'check_file', file_name=file_name)


if __name__ == '__main__':
    unittest.main()
