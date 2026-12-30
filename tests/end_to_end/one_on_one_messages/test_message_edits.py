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


class TestMessageEdits(unittest.TestCase):
    """Edit logged direct messages and inspect their complete revision history."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_edit_long_unicode_message_without_creating_duplicate_messages(self) -> None:
        """Retain ordered original/edit text and timestamps across all three viewers."""
        random_text = ''.join(random.Random(20261015).choices(string.ascii_letters + string.digits, k=3000))
        revisions   = ['alice revision original',
                       'alice Unicode edit: café e\u0301 Ελληνικά العربية 漢字 🙂 👩🏽\u200d💻',
                       'alice multipart Unicode edit: ' + random_text + ' — Grüße 東京 🌍',
                       'alice final short Unicode edit: naïve résumé 雪 ❄️']
        markers = ['alice before revisions', revisions[0], 'alice after revisions',
                   'bob before revisions', 'bob revision original', 'bob after revisions']
        order = list(markers)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'check_self_destruct_timer', value=0)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for text in markers:
            side = User(text.split(' ', 1)[0])
            run_action(session, side, 'send_message', text=text)
            for endpoint_side in session.sides:
                run_action(session, endpoint_side, 'check_saved_message', text=text)
        for side in session.sides:
            run_action(session, side, 'load_history', method='command', keep=f'{side} before revisions', order=order)
            run_action(session, side, 'capture_direct_edit', text=f'{side} revision original', order=order)
        snapshot     = json.loads((session.shared / 'alice.direct_edit.json').read_text(encoding='utf-8'))
        packet_count = int(snapshot['packet_count'])

        for index in range(1, len(revisions)):
            run_action(session, User.Alice, 'edit_message', text=revisions[index - 1], keep=revisions[index])
            order[1] = revisions[index]
            # Demand an actual multipart packet increase rather than inferring it from text length.
            minimum_packets = 2 if index == 2 else 1
            for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
                run_action(session, side, 'check_direct_edit', which=User.Alice, text=revisions[index],
                           direction=direction, order=order, revisions=revisions[:index + 1],
                           count=packet_count + minimum_packets if side == User.Alice else 0)
            report       = json.loads((session.shared / 'alice.edit_packets.json').read_text(encoding='utf-8'))
            packet_count = int(report['count'])
        for side, endpoint in ((User.Alice, 'transmitter'), (User.Alice, 'receiver'), (User.Bob, 'receiver')):
            run_action(session, side, 'check_revision_view', which=User.Alice, method=endpoint, order=revisions)

    def test_view_previous_versions_of_edited_message(self) -> None:
        """Inspect prior text/timestamps and retain both senders' message identities."""
        markers = ['alice before edit', 'alice direct original', 'alice after edit',
                   'bob before edit', 'bob direct original', 'bob after edit']
        order = list(markers)

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'check_self_destruct_timer', value=0)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        for text in markers:
            side = User(text.split(' ', 1)[0])
            run_action(session, side, 'send_message', text=text)
            for endpoint_side in session.sides:
                run_action(session, endpoint_side, 'check_saved_message', text=text)
        for side in session.sides:
            run_action(session, side, 'load_history', method='command', keep=f'{side} before edit', order=order)
            run_action(session, side, 'capture_direct_edit', text=f'{side} direct original', order=order)

        for sender, index in ((User.Alice, 1), (User.Bob, 4)):
            replacement = f'{sender} edited direct replacement'
            run_action(session, sender, 'edit_message', text=markers[index], keep=replacement)
            order[index] = replacement
            for side in session.sides:
                direction = MsgDir.Outgoing if side == sender else MsgDir.Incoming
                run_action(session, side, 'check_direct_edit', which=sender, text=replacement, direction=direction,
                           order=order)
            if sender == User.Alice:
                for side, endpoint in ((User.Alice, 'transmitter'), (User.Alice, 'receiver'), (User.Bob, 'receiver')):
                    run_action(session, side, 'check_revision_view', which=User.Alice, method=endpoint,
                               order=[markers[1], replacement])


if __name__ == '__main__':
    unittest.main()
