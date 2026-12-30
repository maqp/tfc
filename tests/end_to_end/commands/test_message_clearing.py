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
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


PEERS = {User.Alice : User.Bob,
         User.Bob   : User.Alice,
         User.Chuck : User.David,
         User.David : User.Chuck}


class TestMessageClearing(unittest.TestCase):
    """Clear direct-chat displays while retaining their authenticated saved histories."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore four friends and enable logging for two independent direct chats."""
        self.session = load_test_users(self)

        for side in self.session.sides:
            run_action(self.session, side, 'select_group_contact', which=PEERS[side])
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(self.session, side, 'check_edit_logging', enabled=True)

    def test_clear_visible_messages_without_deleting_saved_history(self) -> None:
        """Reset visible rows, deselect with Clear, and restore only saved messages."""
        unlogged = 'bob unlogged direct clear exclusion'
        whisper  = 'alice whispered direct clear exclusion'

        session = self.session
        saved   = [f'{side} saved direct clear control' for side in session.sides]
        for sender, text in zip(session.sides, saved, strict=True):
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'save_contact_option', setting='logging', enabled=False)
            run_action(session, side, 'check_edit_logging', enabled=False)
        run_action(session, User.Bob, 'send_message', text=unlogged)
        run_action(session, User.Alice, 'check_message', text=unlogged, direction=MsgDir.Incoming)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_unsaved_message', text=unlogged)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        run_action(session, User.Alice, 'send_whisper', text=whisper)
        run_action(session, User.Bob, 'check_whisper', text=whisper)

        for side, own in zip(session.sides, saved, strict=True):
            with self.subTest(viewer=side):
                order = [text for author, text in zip(session.sides, saved, strict=True)
                         if author in (side, PEERS[side])]
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='direct clearing log snapshot')
                before: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                   .read_text(encoding='utf-8'))
                run_action(session, side, 'reset_history_view')
                run_action(session, side, 'check_conversation_view', keep='', missing=[*saved, unlogged, whisper])
                method = 'button' if side in (User.Alice, User.Chuck) else 'command'
                run_action(session, side, 'load_history', method=method,
                           keep=own, order=order, missing=[unlogged, whisper])
                run_action(session, side, 'clear_history_selection')
                run_action(session, side, 'check_conversation_view', keep='', missing=[*saved, unlogged, whisper])
                run_action(session, side, 'select_group_contact', which=PEERS[side])
                run_action(session, side, 'load_history', method='command', keep=own, order=order,
                           missing=[unlogged, whisper])
                run_action(session, side, 'export_history', keep=own, order=order, missing=[unlogged, whisper])
                run_action(session, side, 'capture_forwarding_baseline', count=0, text='direct clearing log snapshot')
                after: dict[str, str] = json.loads((session.shared / f'{side}.forwarding_baseline.json')
                                                  .read_text(encoding='utf-8'))
                self.assertEqual(after['tx_log'], before['tx_log'])
                self.assertEqual(after['rx_log'], before['rx_log'])

        for sender in session.sides:
            text = f'{sender} fresh direct message after screen clearing'
            run_action(session, sender, 'send_message', text=text)
            run_action(session, PEERS[sender], 'check_message', text=text, direction=MsgDir.Incoming)
            for viewer in (sender, PEERS[sender]):
                run_action(session, viewer, 'check_saved_message', text=text)


if __name__ == '__main__':
    unittest.main()
