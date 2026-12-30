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
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestMessagePrivacyPolicy(unittest.TestCase):
    """Choose whether friends' whispers are saved and timed messages disappear."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore two friends with logged ordinary messages as controls."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='logging', enabled=True)
        for side in self.session.sides:
            text = f'{side} privacy policy control'
            run_action(self.session, side, 'send_message', text=text)
            for viewer in self.session.sides:
                run_action(self.session, viewer, 'check_saved_message', text=text)

    def test_choose_whether_to_save_a_friends_whisper_without_changing_the_senders_privacy(self) -> None:
        """Honor or ignore whispers and edits, then reload history after restart."""
        session = self.session
        for respect in (True, False):
            with self.subTest(honor_whispers=respect):
                original = f'alice whisper original with respect {respect}'
                edited   = f'alice whisper replacement with respect {respect}'
                run_action(session, User.Bob, 'save_message_privacy_policy', setting='whisper', enabled=respect)
                run_action(session, User.Alice, 'send_privacy_whisper', text=original)
                run_action(session, User.Alice, 'capture_privacy_message', text=original)
                for side in session.sides:
                    run_action(session, side, 'check_privacy_message', which=User.Alice, setting='whisper', enabled=respect,
                               direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, text=original,
                               keep=f'{side} privacy policy control', revisions=[original])
                run_action(session, User.Alice, 'edit_message', text=original, keep=edited)
                for side in session.sides:
                    run_action(session, side, 'check_privacy_message', which=User.Alice, setting='whisper', enabled=respect,
                               direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, text=edited,
                               keep=f'{side} privacy policy control', revisions=[original, edited])
                session.restart()
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')
                    missing = [original, edited] if side == User.Alice or respect else []
                    run_action(session, side, 'load_history', method='command', keep=f'{side} privacy policy control',
                               missing=missing, order=[] if side == User.Alice or respect else [edited])
                    run_action(session, side, 'check_privacy_message', which=User.Alice, setting='whisper', enabled=respect,
                               direction=MsgDir.Outgoing if side == User.Alice else MsgDir.Incoming, text=edited, method='loaded',
                               keep=f'{side} privacy policy control', revisions=[original, edited])
                    run_action(session, side, 'export_history', keep=f'{side} privacy policy control', missing=missing,
                               order=[] if side == User.Alice or respect else [edited])

    def test_keep_a_timed_message_when_i_ignore_expiry_but_honor_the_other_friends_choice(self) -> None:
        """Edit timed messages both ways and retain only the recipient's ignored request after expiry and restart."""
        session = self.session
        for side, respect in ((User.Alice, True), (User.Bob, False)):
            run_action(session, side, 'save_message_privacy_policy', setting='expiry', enabled=respect)
            run_action(session, side, 'save_self_destruct_timer', value=60)
        for sender in session.sides:
            original = f'{sender} timed privacy original'
            edited   = f'{sender} timed privacy replacement'
            run_action(session, sender, 'send_message', text=original)
            run_action(session, sender, 'capture_privacy_message', text=original)
            run_action(session, sender, 'edit_message', text=original, keep=edited)
        for phase in ('live', 'expired'):
            for side in session.sides:
                run_action(session, side, 'prepare_settings_contact')
                run_action(session, side, 'load_history', method='command', keep=f'{side} privacy policy control')
                for sender in session.sides:
                    run_action(session, side, 'check_privacy_message', which=sender, setting='expiry',
                               enabled=side == User.Alice, direction=MsgDir.Outgoing if side == sender else MsgDir.Incoming,
                               text=f'{sender} timed privacy replacement', method=phase,
                               keep=f'{side} privacy policy control',
                               revisions=[f'{sender} timed privacy original', f'{sender} timed privacy replacement'])
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            missing = ['bob timed privacy original', 'bob timed privacy replacement']
            if side == User.Alice:
                missing.extend(['alice timed privacy original', 'alice timed privacy replacement'])
            run_action(session, side, 'load_history', method='command', keep=f'{side} privacy policy control', missing=missing)
            for sender in session.sides:
                run_action(session, side, 'check_privacy_message', which=sender, setting='expiry',
                           enabled=side == User.Alice, direction=MsgDir.Outgoing if side == sender else MsgDir.Incoming,
                           text=f'{sender} timed privacy replacement', method='expired_loaded',
                           keep=f'{side} privacy policy control',
                           revisions=[f'{sender} timed privacy original', f'{sender} timed privacy replacement'])
            run_action(session, side, 'export_history', keep=f'{side} privacy policy control', missing=missing,
                       order=['alice timed privacy replacement'] if side == User.Bob else [])


if __name__ == '__main__':
    unittest.main()
