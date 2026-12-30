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

import os
import random
import time
import unittest

from unittest.mock import patch

from tests.end_to_end.common.e2e_settings import FILE_DELIVERY_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User
from tests.end_to_end.group_files.traffic_masking_steps import RANDOM_DELAY, STATIC_DELAY


ATTACHMENT = 'Masked Friends attachment.bin'
FILE_BYTES = random.Random(20261129).randbytes(4096)
MEMBERS    = (User.Bob, User.Chuck)


class TestGroupTrafficMasking(unittest.TestCase):
    """Exercise masked group delivery and its wire behavior on the simulated diode."""

    def setUp(self) -> None:
        """Create a two-recipient group beside an existing nonmember contact."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_MASKED_GROUP': '1'}))
        self.session = load_test_users(self)
        session = self.session

        run_action(session, User.Alice, 'open_settings_dialog')
        for setting, value in (('tm_static_delay', STATIC_DELAY), ('tm_random_delay', RANDOM_DELAY)):
            run_action(session, User.Alice, 'edit_numeric_setting', setting=setting, value=value)
        run_action(session, User.Alice, 'save_settings_changes')
        session.restart()

        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Alice, 'edit_group', members=list(MEMBERS))
        for member, other in ((User.Bob, User.Chuck), (User.Chuck, User.Bob)):
            run_action(session, member, 'join_expanded_group', name='Friends', members=[User.Alice, other])
        for recipient in (*MEMBERS, User.David):
            run_action(session, recipient, 'select_group_contact', which=User.Alice)
            run_action(session, recipient, 'save_contact_option', setting='file_reception', enabled=True)
        for member in MEMBERS:
            run_action(session, member, 'select_group')
        run_action(session, User.Alice, 'select_group')

    def test_keep_group_wire_paced_and_deliver_queued_file_before_leaving_masking(self) -> None:
        """Compare idle and loaded wire traffic and deliver the backlog to both members."""
        session = self.session
        message = 'Masked message to Friends'
        normal  = 'Normal message to David after masking'

        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'capture_masked_wire')
        run_action(session, User.Alice, 'sample_masked_wire', method='idle')

        run_action(session, User.Alice, 'send_group_message', text=message)
        (session.working_dirs[User.Alice] / ATTACHMENT).write_bytes(FILE_BYTES)
        run_action(session, User.Alice, 'queue_masked_group_file', file_name=ATTACHMENT)
        run_action(session, User.Alice, 'sample_masked_wire', method='active')
        run_action(session, User.Alice, 'stop_group_masking')
        run_action(session, User.Alice, 'queue_normal_message', text=normal)
        run_action(session, User.David, 'check_message', text=normal, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_masked_drain')

        for member in MEMBERS:
            run_action(session, member, 'check_group_message', text=message, direction=MsgDir.Incoming)
        self.check_received_attachments(session)
        run_action(session, User.David, 'check_group_message_absent', text=message)
        run_action(session, User.David, 'check_file_cancelled', file_name=ATTACHMENT)

    def check_received_attachments(self, session: FunctionalitySession) -> None:
        """Poll the real Receiver output until each member has one exact attachment."""
        deadline = time.monotonic() + FILE_DELIVERY_TIMEOUT_SECONDS
        for member in MEMBERS:
            with self.subTest(member=member):
                received = session.working_dirs[member] / 'external_files' / 'received_files'
                while time.monotonic() < deadline:
                    session.check_workers()
                    matches = list(received.rglob(f'{ATTACHMENT}.*'))
                    if matches and matches[0].stat().st_size >= len(FILE_BYTES):
                        break
                    time.sleep(0.1)
                else:
                    self.fail(f'{member} did not save the drained attachment')
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].read_bytes(), FILE_BYTES)


if __name__ == '__main__':
    unittest.main()
