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
from tests.end_to_end.common.statics import MsgDir, User


class TestBlockedGroupDelivery(unittest.TestCase):
    """Refuse whole-group operations while retaining blocked and eligible members."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create their own logged group."""
        self.session = load_test_users(self)

        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.Chuck, User.David])
        for side in (User.Bob, User.Chuck, User.David):
            members = [peer for peer in session.sides if peer != side]
            run_action(session, side, 'join_expanded_group', name='Friends', members=members)
        for side in session.sides:
            run_action(session, side, 'save_group_option', setting='logging', enabled=True)

    def test_refuse_group_messages_edits_files_and_forwards_with_blocked_member(self) -> None:
        """Refuse every sender's group operations without partial delivery or changes to the original."""
        session = self.session
        for sender in session.sides:
            original  = f'{sender} group original before blocking a member'
            refused   = f'{sender} refused group message with a blocked member'
            edit      = f'{sender} refused group edit with a blocked member'
            probe     = f'{sender} group delivery barrier after blocked refusals'
            file_name = f'{sender}-refused-blocked-group.bin'
            members   = [peer for peer in session.sides if peer != sender]

            run_action(session, sender, 'send_group_message', text=original)
            for viewer in session.sides:
                run_action(session, viewer, 'check_group_saved', text=original)
            run_action(session, sender, 'prepare_settings_contact')
            run_action(session, sender, 'change_contact_blocking', method='menu', enabled=True, value='apply')
            run_action(session, sender, 'select_group')
            with self.subTest(sender=sender, path='composer and backend'):
                run_action(session, sender, 'reject_blocked_group_delivery', text=original, keep=edit,
                           missing=refused, file_name=file_name, members=members)
            for viewer in session.sides:
                run_action(session, viewer, 'capture_forwarding_baseline', profile='main', which='group', text=original,
                           direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming, count=1)
            with self.subTest(sender=sender, path='confirmed forwarding copy'):
                run_action(session, sender, 'open_forwarding', text=original, keep='Prior group forwarding draft')
                run_action(session, sender, 'choose_forwarding_destination', text=original, profile='main', which='group')
                run_action(session, sender, 'reject_blocked_group_forward', text=original)
                for viewer in session.sides:
                    run_action(session, viewer, 'check_forwarding_unsent')

            # Fresh multicast delivery flushes every eligible route before checking for partial refused sends.
            run_action(session, sender, 'check_restored_blocking')
            run_action(session, sender, 'change_contact_blocking', method='menu', enabled=False, value='apply')
            for viewer in session.sides:
                run_action(session, viewer, 'select_group')
            run_action(session, sender, 'send_group_message', text=probe, count=1)
            for viewer in session.sides:
                run_action(session, viewer, 'check_rejected_group_delivery', text=original, keep=probe,
                           missing=[refused, edit], file_name=file_name)
                expected = [peer for peer in session.sides if peer != viewer]
                run_action(session, viewer, 'check_group_membership', name='Friends', members=expected)


if __name__ == '__main__':
    unittest.main()
