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

from tests.end_to_end.common.blocking_checks import deliver_file
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.profile_migration import create_replacement_migration_group, exchange_messages
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestReplacementGroupDelivery(unittest.TestCase):
    """Deliver messages and multicast files only to Alice's surviving group members."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and create a three-person group under Alice's migrated account."""
        self.session = load_test_users(self)

        session = self.session
        for peer in (User.Alice, User.Bob, User.David):
            run_action(session, User.Chuck, 'select_migration_contact', which=peer, profile='old')
            run_action(session, User.Chuck, 'save_contact_option', setting='file_reception', enabled=True)
        create_replacement_migration_group(session)
        for side in (User.Alice, User.Bob, User.David):
            for peer in (User.Alice, User.Bob, User.David):
                if peer != side:
                    run_action(session, side, 'select_migration_contact', which=peer, profile='new')
                    run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_send_group_messages_and_files_after_excluding_chuck(self) -> None:
        """Check every author's exact delivery and keep Chuck's live messages and disk free of their files."""
        session = self.session
        for sender in (User.Alice, User.Bob, User.David):
            with self.subTest(sender=sender):
                recipients = [side for side in (User.Alice, User.Bob, User.David) if side != sender]
                name       = f'{sender} migrated group attachment.bin'
                for receiver in recipients:
                    run_action(session, receiver, 'select_migration_contact', which=sender, profile='new')
                    run_action(session, receiver, 'watch_incoming_file')
                run_action(session, sender, 'select_group')
                run_action(session, sender, 'send_file', which='group', file_name=name)
                for receiver in recipients:
                    run_action(session, receiver, 'check_file', file_name=name)
                run_action(session, sender, 'check_file_cancelled', file_name=name)

                text = f'{sender}: migrated group message after file delivery 🌍\nOnly Alice, Bob, and David'
                run_action(session, sender, 'send_group_message', text=text, method='paste')
                for viewer in (User.Alice, User.Bob, User.David):
                    run_action(session, viewer, 'check_group_message', text=text,
                               direction=MsgDir.Outgoing if viewer == sender else MsgDir.Incoming)
                # Prove Chuck's retained route is live before the negative delivery checks.
                exchange_messages(session, User.Bob, User.Chuck, f'Chuck is online after {sender} multicast')
                run_action(session, User.Chuck, 'check_group_message_absent', text=text)
                run_action(session, User.Chuck, 'check_file_cancelled', file_name=name)
                run_action(session, User.Chuck, 'check_group_absent', text=text)
                run_action(session, User.Chuck, 'check_migration_unseen')

        for side, members in ((User.Alice, [User.Bob, User.David]),
                              (User.Bob,   [User.Alice, User.David]),
                              (User.David, [User.Alice, User.Bob])):
            run_action(session, side, 'check_group_membership', name='Friends', members=members,
                       member_profiles={User.Alice: 'migrated'})
        exchange_messages(session, User.Bob, User.Chuck, 'direct file route remains enabled')
        deliver_file(session, User.Bob, User.Chuck, 'Chuck can still receive direct files.bin')
        run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)


if __name__ == '__main__':
    unittest.main()
