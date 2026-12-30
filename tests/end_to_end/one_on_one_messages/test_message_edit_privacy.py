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

import random
import string
import unittest

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestMessageEditPrivacy(unittest.TestCase):
    """Keep private original and edited text out of authenticated logs and exports."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's isolated users with their established contact keys."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

    def test_edit_whispers_without_saving_original_or_edited_text(self) -> None:
        """Retain whisper revisions live while excluding them from logs and exports."""
        self.exercise_private_edits(whisper=True)

    def test_edit_messages_with_logging_off_without_saving_previous_versions(self) -> None:
        """Keep unlogged originals and edits out of saved history through restart."""
        self.exercise_private_edits(whisper=False)

    def exercise_private_edits(self, *, whisper: bool) -> None:
        """Edit private text, inspect its viewers, and prove only logged controls survive."""
        kind     = 'whisper' if whisper else 'unlogged'
        original = f'alice private {kind} original'

        random_text = ''.join(random.Random(20261018).choices(string.ascii_letters + string.digits, k=3000))
        revisions   = [original, f'alice private {kind} Unicode revision: café 東京 🙂',
                       f'alice private {kind} multipart revision: ' + random_text + ' — Grüße 雪 🌍']
        controls    = ['alice logged privacy control', 'bob logged privacy control']
        probe       = 'alice logged probe after private edits'

        session = self.session
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        for side, text in zip(session.sides, controls, strict=True):
            run_action(session, side, 'send_message', text=text)
            for endpoint_side in session.sides:
                run_action(session, endpoint_side, 'check_saved_message', text=text)
        for side in session.sides:
            if not whisper:
                run_action(session, side, 'save_contact_option', setting='logging', enabled=False)
            run_action(session, side, 'check_edit_logging', enabled=whisper)
            run_action(session, side, 'capture_private_log_baseline', order=controls)
        run_action(session, User.Alice, 'send_whisper' if whisper else 'send_message', text=original)
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'capture_private_edit', text=original, direction=direction, setting=kind,
                       count=2 if side == User.Alice else 3)
            run_action(session, side, 'check_private_edit_logs', which=User.Alice, direction=direction, missing=[original],
                       order=controls)
        for index in (1, 2):
            run_action(session, User.Alice, 'edit_message', text=revisions[index - 1], keep=revisions[index])
            for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
                run_action(session, side, 'check_private_edit', which=User.Alice, direction=direction,
                           text=revisions[index], revisions=revisions[:index + 1],
                           count=(1 if index == 1 else 3) if side == User.Bob else 0)
                run_action(session, side, 'check_private_edit_logs', which=User.Alice, direction=direction,
                           missing=revisions[:index + 1], order=controls)
        for side, endpoint in ((User.Alice, 'transmitter'), (User.Alice, 'receiver'), (User.Bob, 'receiver')):
            run_action(session, side, 'check_revision_view', which=User.Alice, method=endpoint, setting='private',
                       order=revisions)

        # A logged delivery drains earlier traffic before the final physical-record comparison.
        for side in session.sides:
            run_action(session, side, 'save_contact_option', setting='logging', enabled=True)
            run_action(session, side, 'check_edit_logging', enabled=True)
        run_action(session, User.Alice, 'send_message', text=probe)
        order = [*controls, probe]
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'check_saved_message', text=probe)
            run_action(session, side, 'check_private_edit_logs', which=User.Alice, direction=direction, missing=revisions,
                       order=order, count=1)

        session.restart()
        for side, direction in ((User.Alice, MsgDir.Outgoing), (User.Bob, MsgDir.Incoming)):
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'check_private_edit_logs', which=User.Alice, direction=direction, missing=revisions,
                       order=order, count=1, method='restored')
            run_action(session, side, 'load_history', method='command', keep=f'{side} logged privacy control',
                       missing=revisions, order=order)
            run_action(session, side, 'export_history', keep=f'{side} logged privacy control', missing=revisions)
            run_action(session, side, 'check_private_edit_logs', which=User.Alice, direction=direction, missing=revisions,
                       order=order, count=1, method='restored')


if __name__ == '__main__':
    unittest.main()
