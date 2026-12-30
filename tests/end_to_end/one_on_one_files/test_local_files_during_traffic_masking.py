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

from pathlib import Path

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestLocalFileOperationsDuringTrafficMasking(unittest.TestCase):
    """Keep local imports and plaintext exports separate from masked contact attachments."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Enable real file reception and fast masking on both isolated Alice/Bob installations."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)
            run_action(self.session, side, 'open_settings_dialog')
            run_action(self.session, side, 'edit_bool_setting', setting='confirm_tm_files', enabled=True)
            for setting in ('tm_static_delay', 'tm_random_delay'):
                run_action(self.session, side, 'edit_numeric_setting', setting=setting, value=0.1)
            run_action(self.session, side, 'save_settings_changes')
        # The sender processes read their masking delays at startup.
        self.session.restart()
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'set_traffic_masking', enabled=True)
            run_action(self.session, side, 'check_settings_masking_state', enabled=True)

    def local_file(self, name: str) -> Path:
        """Create known binary bytes without using the contact attachment action."""
        path = self.session.working_dirs[User.Alice] / name
        path.write_bytes(bytes(range(256)) * 3 + name.encode() + b'\x00\r\n\xff')
        return path

    def check_messaging_without_attachments(self, phase: str) -> None:
        """Deliver fresh chat in both directions and inspect both installations for file leaks."""
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can still chat {phase}'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
        for side in self.session.sides:
            run_action(self.session, side, 'check_no_contact_file_transfer')

    def test_classify_is_blocked_during_traffic_masking_and_works_after_masking_is_disabled(self) -> None:
        """Reject both the menu click and a stale activation, then import locally after unmasking."""
        session = self.session
        source  = self.local_file('classification after masking.bin')
        for side in session.sides:
            run_action(session, side, 'reject_classification_during_masking')
            run_action(session, side, 'check_classification_not_imported')
        self.check_messaging_without_attachments('after classification was blocked during masking')
        for side in session.sides:
            run_action(session, side, 'set_traffic_masking', enabled=False)
            run_action(session, side, 'check_settings_masking_state', enabled=False)
        run_action(session, User.Alice, 'request_classification')
        run_action(session, User.Alice, 'choose_classification_file', file_name=source.name)
        run_action(session, User.Alice, 'answer_classification_approval', method='confirm')
        run_action(session, User.Alice, 'check_classified_file', file_name=f'{source.name}.0')
        destination = session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'classified'
        self.assertEqual({path.name: path.read_bytes() for path in destination.iterdir()},
                         {f'{source.name}.0': source.read_bytes()})
        self.assertFalse((session.working_dirs[User.Bob] / 'Downloads' / 'tfc' / 'classified').exists())
        self.check_messaging_without_attachments('after classification was restored')

    def test_declassify_is_blocked_during_traffic_masking_and_works_after_masking_is_disabled(self) -> None:
        """Block plaintext export during masking and require password and consent after unmasking."""
        session = self.session
        source  = self.local_file('plaintext export after masking.bin')
        before  = source.read_bytes()
        for side in session.sides:
            run_action(session, side, 'reject_declassification_during_masking')
        self.check_messaging_without_attachments('after declassification was blocked during masking')
        for side in session.sides:
            run_action(session, side, 'set_traffic_masking', enabled=False)
            run_action(session, side, 'check_settings_masking_state', enabled=False)
        run_action(session, User.Alice, 'open_declassification')
        run_action(session, User.Alice, 'reject_declassification_authentication')
        run_action(session, User.Alice, 'check_declassification_not_exported')
        run_action(session, User.Alice, 'open_declassification')
        run_action(session, User.Alice, 'choose_declassification_file', method='cancel')
        run_action(session, User.Alice, 'check_declassification_not_exported')
        run_action(session, User.Alice, 'open_declassification')
        run_action(session, User.Alice, 'choose_declassification_file', file_name=source.name)
        run_action(session, User.Alice, 'answer_declassification_warning', method='cancel')
        run_action(session, User.Alice, 'check_declassification_not_exported')
        self.assertEqual(source.read_bytes(), before)
        self.check_messaging_without_attachments('after a plaintext export was canceled')
        # A successful password entry for the canceled warning must not authorize the next export.
        run_action(session, User.Alice, 'open_declassification')
        run_action(session, User.Alice, 'choose_declassification_file', file_name=source.name)
        run_action(session, User.Alice, 'answer_declassification_warning', method='confirm')
        run_action(session, User.Alice, 'check_declassified_file', file_name=f'{source.name}.0')
        destination = session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'declassified'
        self.assertEqual({path.name: path.read_bytes() for path in destination.iterdir()}, {f'{source.name}.0': before})
        self.assertEqual(source.read_bytes(), before)
        self.assertFalse((session.working_dirs[User.Bob] / 'Downloads' / 'tfc' / 'declassified').exists())
        for side in session.sides:
            run_action(session, side, 'check_settings_masking_state', enabled=False)
            run_action(session, side, 'check_classification_not_imported')
        self.check_messaging_without_attachments('after an approved plaintext export')


if __name__ == '__main__':
    unittest.main()
