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


BOB_HISTORY   = ['alice packet-log Bob first café 東京 🙂', 'bob packet-log Alice reply', 'alice packet-log Bob last']
CHUCK_HISTORY = ['alice packet-log Chuck first', 'chuck packet-log Alice reply', 'alice packet-log Chuck last']


class TestMessageHistoryManagement(unittest.TestCase):
    """Export and delete one contact's logs while preserving other conversations."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob/Chuck installations and select their main profiles."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob, User.Chuck))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def test_export_only_selected_contact_history_in_message_order(self) -> None:
        """Export both directions in order while excluding other chats, whispers, and unlogged text."""
        whisper  = 'alice packet-log export whisper'
        unlogged = 'alice packet-log export unlogged'
        probe    = 'alice packet-log export probe'

        session = self.session
        self.prepare_histories()
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        run_action(session, User.Alice, 'send_whisper', text=whisper)
        run_action(session, User.Bob, 'check_whisper', text=whisper)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'save_contact_option', setting='logging', enabled=False)
            run_action(session, side, 'check_edit_logging', enabled=False)
        run_action(session, User.Alice, 'send_message', text=unlogged)
        run_action(session, User.Bob, 'check_message', text=unlogged, direction=MsgDir.Incoming)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_unsaved_message', text=unlogged)
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        run_action(session, User.Alice, 'send_message', text=probe)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=probe)

        session.restart()
        routes = ((User.Alice, User.Bob, [*BOB_HISTORY, probe], CHUCK_HISTORY),
                  (User.Bob, User.Alice, [*BOB_HISTORY, probe], CHUCK_HISTORY),
                  (User.Alice, User.Chuck, CHUCK_HISTORY, [*BOB_HISTORY, probe]),
                  (User.Chuck, User.Alice, CHUCK_HISTORY, [*BOB_HISTORY, probe]))
        for side, peer, order, other_history in routes:
            with self.subTest(viewer=side, peer=peer):
                run_action(session, side, 'select_group_contact', which=peer)
                keep = next(text for text in order if text.startswith(f'{side} '))

                missing = [*other_history, whisper, unlogged]
                run_action(session, side, 'load_history', method='command', keep=keep, order=order, missing=missing)
                run_action(session, side, 'export_history', keep=keep, order=order, missing=missing)

    def test_exporting_history_with_path_characters_in_the_nickname_keeps_both_logs_in_the_export_folder(self) -> None:
        """Export a blocked contact's history with separators and literal percent signs escaped."""
        session = self.session
        text    = 'alice saved this message before exporting history'
        run_action(session, User.Alice, 'save_contact_option', setting='logging', enabled=True)
        run_action(session, User.Alice, 'change_nick_gui', nick='Bob / Docs\\%2F')
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_saved_message', text=text)

        run_action(session, User.Alice, 'change_contact_blocking', method='menu', enabled=True, value='apply')
        run_action(session, User.Alice, 'export_history', method='button', keep=text, order=[text])
        folder = session.working_dirs[User.Alice] / 'exported_logs'
        files  = sorted(folder.iterdir())
        self.assertEqual(len(files), 2)
        for program, path in zip(('Receiver', 'Transmitter'), files, strict=True):
            self.assertTrue(path.name.startswith(f'{program} - Plaintext log (Bob %2F Docs%5C%252F) ['), path.name)
            self.assertEqual(path.resolve().parent, folder)

    def test_delete_contact_history_without_deleting_other_histories(self) -> None:
        """Cancel deletion before authenticating it, then retain other logs and new messages through restart."""
        probe = 'alice packet-log after contact history removal'

        session = self.session
        self.prepare_histories()
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
        run_action(session, User.Alice, 'load_history', method='button', keep=BOB_HISTORY[0], order=BOB_HISTORY)
        run_action(session, User.Alice, 'clear_history_selection')
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
        run_action(session, User.Alice, 'check_saved_message', text=BOB_HISTORY[0])
        run_action(session, User.Alice, 'remove_contact_logs', keep=BOB_HISTORY[0])
        run_action(session, User.Bob, 'select_group_contact', which=User.Alice)
        for text in BOB_HISTORY:
            run_action(session, User.Bob, 'check_saved_message', text=text)
        run_action(session, User.Alice, 'select_group_contact', which=User.Chuck)
        for text in CHUCK_HISTORY:
            run_action(session, User.Alice, 'check_saved_message', text=text)
        run_action(session, User.Alice, 'select_group_contact', which=User.Bob)
        run_action(session, User.Alice, 'send_message', text=probe)
        for side in (User.Alice, User.Bob):
            run_action(session, side, 'check_saved_message', text=probe)

        session.restart()
        routes = ((User.Alice, User.Bob, [probe], BOB_HISTORY),
                  (User.Bob, User.Alice, [*BOB_HISTORY, probe], CHUCK_HISTORY),
                  (User.Alice, User.Chuck, CHUCK_HISTORY, [*BOB_HISTORY, probe]),
                  (User.Chuck, User.Alice, CHUCK_HISTORY, [*BOB_HISTORY, probe]))
        for side, peer, history, missing in routes:
            with self.subTest(viewer=side, peer=peer):
                run_action(session, side, 'select_group_contact', which=peer)
                keep = next(text for text in history if text.startswith(f'{side} '))
                run_action(session, side, 'load_history', method='command', keep=keep, order=history, missing=missing)
                run_action(session, side, 'export_history', keep=keep, order=history, missing=missing)

    def prepare_histories(self) -> None:
        """Save both authors' ordered messages under each of Alice's two saved friendships."""
        session = self.session
        for peer, history in ((User.Bob, BOB_HISTORY), (User.Chuck, CHUCK_HISTORY)):
            for side, target in ((User.Alice, peer), (peer, User.Alice)):
                run_action(session, side, 'select_group_contact', which=target)
                run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
                run_action(session, side, 'check_edit_logging', enabled=True)
            for text in history:
                sender = User(text.split(' ', 1)[0])
                target = peer if sender == User.Alice else User.Alice
                run_action(session, sender, 'send_search_message', text=text)
                run_action(session, sender, 'check_message', text=text, direction=MsgDir.Outgoing)
                run_action(session, target, 'check_message', text=text, direction=MsgDir.Incoming)
                for side in (User.Alice, peer):
                    run_action(session, side, 'check_saved_message', text=text)


if __name__ == '__main__':
    unittest.main()
