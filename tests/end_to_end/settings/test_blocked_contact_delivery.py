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
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import User


PEERS = {User.Alice: User.Bob, User.Bob: User.Alice, User.Chuck: User.Alice, User.David: User.Alice}


class TestBlockedContactDelivery(unittest.TestCase):
    """Refuse blocked composer and backend submissions without changing saved messages."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable history and files on each tested route."""
        self.session = load_test_users(self)

        for sender, peer in PEERS.items():
            for side, recipient in ((sender, peer), (peer, sender)):
                run_action(self.session, side, 'select_group_contact', which=recipient)
                run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_refuse_messages_edits_and_files_to_blocked_contact(self) -> None:
        """Cancel an active edit, reject every outbound path, then restore real edits, messages, and files."""
        session = self.session
        for sender, peer in PEERS.items():
            with self.subTest(sender=sender, peer=peer):
                for side, recipient in ((sender, peer), (peer, sender)):
                    run_action(session, side, 'select_group_contact', which=recipient)
                original  = f'{sender} original before blocked outgoing delivery'
                edited    = f'{sender} replacement after unblocking café 東京 🙂'
                refused   = f'{sender} refused message while blocked'
                file_name = f'{sender}-refused-blocked.bin'

                refused_edit = f'{sender} refused edit while blocked'
                unsent_edit  = f'{sender} unsubmitted edit canceled by blocking'
                run_action(session, sender, 'send_message', text=original)
                for side in (sender, peer):
                    run_action(session, side, 'check_saved_message', text=original)
                run_action(session, sender, 'open_edit_with_draft', text=original,
                           keep='draft before blocking', value=unsent_edit)
                run_action(session, sender, 'change_contact_blocking', method='menu', enabled=True, value='apply')
                run_action(session, sender, 'reject_blocked_delivery', text=original, keep=refused_edit,
                           missing=refused, file_name=file_name)
                run_action(session, sender, 'change_contact_blocking', method='menu', enabled=False, value='apply')
                run_action(session, sender, 'edit_message', text=original, keep=edited)
                probe = f'{sender} fresh message after blocked refusals'
                run_action(session, sender, 'send_message', text=probe)
                for side in (sender, peer):
                    run_action(session, side, 'check_saved_message', text=edited)
                    for missing in (refused, refused_edit, unsent_edit):
                        run_action(session, side, 'check_canceled_message_absent', text=missing, keep=probe)
                    run_action(session, side, 'check_file_cancelled', file_name=file_name)
                restored = f'{sender}-restored-after-blocked-refusal.bin'
                run_action(session, peer, 'watch_incoming_file')
                check_id = session.send(peer, 'check_file', file_name=restored)
                run_action(session, sender, 'send_file', file_name=restored)
                session.wait_result(peer, check_id)


if __name__ == '__main__':
    unittest.main()
