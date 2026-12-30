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

from tests.end_to_end.common.e2e_settings import ACTION_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestPreviewNameLookupReplacement(unittest.TestCase):
    """Replace real message previews with Relay contact and group name lookups."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice/Bob and enable previews for their direct and group conversations."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        session = self.session
        run_action(session, User.Alice, 'create_group')
        run_action(session, User.Bob, 'join_group')
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, viewer, 'message_preview_settings', setting='contact', which=peer,
                       value='prepare', enabled=True)
            run_action(session, viewer, 'message_preview_settings', setting='group', which='Friends',
                       value='save', enabled=True)

    def test_replace_message_preview_with_contact_or_group_name_lookup(self) -> None:
        """Keep only the newest overlay through both lookup types, resizing, replacement, click, and expiry."""
        session = self.session
        for viewer, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            for method in ('member', 'group'):
                with self.subTest(viewer=viewer, lookup=method):
                    prefix      = f'{viewer} {method} lookup replaces message preview'
                    receiver_id = session.send(viewer, 'observe_preview_overlays', which=peer, text=prefix, method=method)
                    for stage, kind in (('first', 'contact'), ('replacement', 'group'),
                                        ('after_whois', 'contact'), ('expiry', 'group')):
                        self.wait_preview_observer(viewer, receiver_id + ':' + stage)
                        run_action(session, peer, 'observe_message_preview', setting=kind, which=viewer,
                                   text=f'{prefix} {stage}', direction=MsgDir.Outgoing, value='inactive', enabled=True, count=0)
                    session.wait_result(viewer, receiver_id)

    def wait_preview_observer(self,
                              viewer     : User,
                              command_id : str,
                              ) -> None:
        """Arm the receiving endpoint before letting its peer send the next real message."""
        session  = self.session
        deadline = time.monotonic() + ACTION_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            session.check_workers()
            record = read_record(session.shared / f'{viewer}.preview_armed.json')
            if record is not None and record['id'] == command_id:
                return
            time.sleep(0.1)
        self.fail('Receiver did not arm its preview/name-lookup replacement observer')


if __name__ == '__main__':
    unittest.main()
