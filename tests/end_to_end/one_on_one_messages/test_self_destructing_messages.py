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


class TestSelfDestructingMessages(unittest.TestCase):
    """Expire real short and multipart messages with and without traffic masking."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_make_short_and_long_messages_disappear_for_sender_and_recipient(self) -> None:
        """Remove timed messages from both displays, history caches, and log files."""
        random_text = ''.join(random.Random(20261013).choices(string.ascii_letters + string.digits, k=3000))
        short       = 'Alice timed short message'
        multipart   = 'Bob timed multipart message: ' + random_text

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'send_message', text=f'{side} untimed control')
        for side in session.sides:
            run_action(session, side, 'check_saved_message', text=f'{side} untimed control')
            run_action(session, side, 'save_self_destruct_timer', value=60)

        for side, text in ((User.Alice, short), (User.Bob, multipart)):
            run_action(session, side, 'send_message', text=text)
        for side, text, packets in ((User.Alice, short, 1), (User.Bob, multipart, 2)):
            run_action(session, side, 'check_self_destructing_message',
                       text=text, direction=MsgDir.Outgoing, value=60, count=packets)
        for side, text in ((User.Alice, multipart), (User.Bob, short)):
            run_action(session, side, 'check_self_destructing_message', text=text, direction=MsgDir.Incoming)

        # Populate stored-history views before expiry so filtering on reload cannot hide a stale cache.
        for side, text in ((User.Alice, short), (User.Bob, multipart)):
            run_action(session, side, 'load_history', method='command', keep=text)
        for side in session.sides:
            run_action(session, side, 'wait_self_destructing_messages_removed',
                       missing=[short, multipart], keep=f'{side} untimed control')
            run_action(session, side, 'load_history', method='command',
                       missing=[short, multipart], keep=f'{side} untimed control')

    def test_make_messages_disappear_while_traffic_masking_is_enabled(self) -> None:
        """Expire messages and stored packets while both senders keep masking traffic."""
        random_text = ''.join(random.Random(20261014).choices(string.ascii_letters + string.digits, k=3000))
        short       = 'Alice masked timed short message'
        multipart   = 'Bob masked timed multipart message: ' + random_text

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            # Leave time to inspect a multipart delivery before the real one-minute deadline.
            run_action(session, side, 'open_settings_dialog')
            for setting in ('tm_static_delay', 'tm_random_delay'):
                run_action(session, side, 'edit_numeric_setting', setting=setting, value=0.1)
            run_action(session, side, 'save_settings_changes')
            run_action(session, side, 'open_settings_dialog')
            for setting in ('tm_static_delay', 'tm_random_delay'):
                run_action(session, side, 'check_numeric_setting', setting=setting, value=0.1)
            run_action(session, side, 'close_settings_dialog')
        # Sender processes load these delays at startup rather than receiving live updates.
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'send_message', text=f'{side} masked expiry control')
            run_action(session, side, 'check_saved_message', text=f'{side} masked expiry control')
            run_action(session, side, 'save_self_destruct_timer', value=60)
            run_action(session, side, 'set_traffic_masking', enabled=True)
            run_action(session, side, 'check_settings_masking_state', enabled=True)
        for side, text in ((User.Alice, short), (User.Bob, multipart)):
            run_action(session, side, 'send_message', text=text)
        for side, text, packets in ((User.Alice, short, 1), (User.Bob, multipart, 2)):
            run_action(session, side, 'check_self_destructing_message',
                       text=text, direction=MsgDir.Outgoing, value=60, count=packets)
        for side, text in ((User.Alice, multipart), (User.Bob, short)):
            run_action(session, side, 'check_self_destructing_message', text=text, direction=MsgDir.Incoming)
        for side in session.sides:
            run_action(session, side, 'load_history', method='command', keep=f'{side} masked expiry control')
        for side in session.sides:
            run_action(session, side, 'wait_self_destructing_messages_removed',
                       missing=[short, multipart], keep=f'{side} masked expiry control')
            run_action(session, side, 'check_settings_masking_state', enabled=True)
            run_action(session, side, 'load_history', method='command', missing=[short, multipart],
                       keep=f'{side} masked expiry control')
            run_action(session, side, 'export_history', missing=[short, multipart],
                       keep=f'{side} masked expiry control')
            run_action(session, side, 'set_traffic_masking', enabled=False)
            run_action(session, side, 'check_settings_masking_state', enabled=False)


class TestSelfDestructingMessageTimers(unittest.TestCase):
    """Retain original deadlines and keep another contact untimed."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def test_keep_sent_message_expiry_time_when_timer_setting_changes(self) -> None:
        """Keep sent deadlines and unrelated messages through timer changes and expiry."""
        old     = 'Alice sent with the original one-minute timer'
        changed = 'Alice sent after changing to five minutes'
        untimed = 'Alice sent after disabling the timer'
        control = 'Alice to Chuck untimed conversation control'

        session = self.session
        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Alice, 'send_message', text=control)
        run_action(session, User.Alice, 'check_message_deadline', text=control, direction=MsgDir.Outgoing, count=0)
        run_action(session, User.Chuck, 'check_message_deadline', text=control, direction=MsgDir.Incoming, value=0)

        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'send_message', text=f'{side} untimed control')
            run_action(session, side, 'check_message_deadline',
                       text=f'{side} untimed control', direction=MsgDir.Outgoing, count=0)

        run_action(session, User.Alice, 'save_self_destruct_timer', value=60)
        run_action(session, User.Alice, 'send_message', text=old)
        run_action(session, User.Alice, 'check_message_deadline', text=old, direction=MsgDir.Outgoing, count=60)
        old_record   = json.loads((session.shared / 'alice.message_deadline.json').read_text(encoding='utf-8'))
        old_deadline = int(old_record['delete_at'])

        run_action(session, User.Alice, 'save_self_destruct_timer', value=300)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_message_deadline', text=old, direction=direction,
                       value=old_deadline)
        run_action(session, User.Alice, 'send_message', text=changed)
        run_action(session, User.Alice, 'check_message_deadline',
                   text=changed, direction=MsgDir.Outgoing, count=300)
        changed_record   = json.loads((session.shared / 'alice.message_deadline.json').read_text(encoding='utf-8'))
        changed_deadline = int(changed_record['delete_at'])
        self.assertGreater(changed_deadline, old_deadline)

        run_action(session, User.Alice, 'save_self_destruct_timer', value=0)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            for text, deadline in ((old, old_deadline), (changed, changed_deadline)):
                run_action(session, side, 'check_message_deadline', text=text, direction=direction,
                           value=deadline)
        run_action(session, User.Alice, 'send_message', text=untimed)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_message_deadline', text=untimed, direction=direction, value=0)
            run_action(session, side, 'load_history', method='command', keep=f'{side} untimed control')
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'wait_changed_timer_expiry', text=old, direction=direction,
                       value=old_deadline, count=changed_deadline,
                       order=[changed, untimed], keep=f'{side} untimed control')
            run_action(session, side, 'load_history', method='command', missing=old,
                       keep=f'{side} untimed control', order=[changed, untimed])

        for side, peer, direction in ((User.Alice, User.Chuck, MsgDir.Outgoing), (User.Chuck, User.Alice, MsgDir.Incoming)):
            run_action(session, side, 'select_self_destruct_contact', which=peer)
            run_action(session, side, 'check_self_destruct_timer', value=0)
            run_action(session, side, 'check_message_deadline', text=control, direction=direction, value=0)


if __name__ == '__main__':
    unittest.main()
