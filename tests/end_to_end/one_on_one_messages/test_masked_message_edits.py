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
import random
import string
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestMaskedMessageEdits(unittest.TestCase):
    """Deliver multipart edits without leaving traffic masking or changing message identities."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore an isolated Alice/Bob friendship with its original contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_edit_long_unicode_message_while_traffic_masking_stays_enabled(self) -> None:
        """Deliver a multipart edit while masking stays active on the sender and its Receiver."""
        markers = ['alice before masked edit', 'alice masked original', 'alice after masked edit',
                   'bob before masked edit', 'bob masked control', 'bob after masked edit']
        order = list(markers)

        random_text = ''.join(random.Random(20261019).choices(string.ascii_letters + string.digits, k=3000))
        edited      = 'alice masked multipart edit: ' + random_text + ' — café 東京 🙂'

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        run_action(session, User.Alice, 'open_settings_dialog')
        for setting in ('tm_static_delay', 'tm_random_delay'):
            run_action(session, User.Alice, 'edit_numeric_setting', setting=setting, value=0.1)
        run_action(session, User.Alice, 'save_settings_changes')
        # Sender processes load the saved masking delays at startup.
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
        for text in markers:
            sender = User(text.split(' ', 1)[0])
            run_action(session, sender, 'send_message', text=text)
            for side in session.sides:
                run_action(session, side, 'check_saved_message', text=text)
        for side, text in ((User.Alice, markers[1]), (User.Bob, markers[4])):
            run_action(session, side, 'load_history', method='command', keep=f'{side} before masked edit', order=order)
            run_action(session, side, 'capture_direct_edit', text=text, order=order)
        baseline     = json.loads((session.shared / 'alice.direct_edit.json').read_text(encoding='utf-8'))
        packet_count = int(baseline['packet_count'])
        run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        run_action(session, User.Alice, 'edit_message', text=markers[1], keep=edited)
        order[1] = edited
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_direct_edit', which=User.Alice, text=edited, direction=direction,
                       order=order, count=packet_count + 2 if side == User.Alice else 0)
            run_action(session, side, 'load_history', method='command', keep=f'{side} before masked edit',
                       missing=markers[1], order=order)
            run_action(session, side, 'export_history', keep=f'{side} before masked edit', missing=markers[1])
            run_action(session, side, 'check_direct_edit', which=User.Alice, text=edited, direction=direction, order=order)
        for side, endpoint in ((User.Alice, 'transmitter'), (User.Alice, 'receiver'), (User.Bob, 'receiver')):
            run_action(session, side, 'check_revision_view', which=User.Alice, method=endpoint, order=[markers[1], edited])
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=True)
        run_action(session, User.Alice, 'set_traffic_masking', enabled=False)
        run_action(session, User.Alice, 'check_settings_masking_state', enabled=False)


if __name__ == '__main__':
    unittest.main()
