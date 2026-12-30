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
import unittest

from pathlib import Path

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestFilePassthrough(unittest.TestCase):
    """Send local files through Passthrough to Receiver's own files directory."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Start two isolated installations with a fresh contact exchange."""
        self.session = self.enterContext(FunctionalitySession(group=True, settings=True))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def source_file(self,
                    name : str,
                    seed : int,
                    ) -> Path:
        """Write deterministic binary data larger than a command packet."""
        path = self.session.working_dirs[User.Alice] / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = random.Random(seed).randbytes(4096)
        path.write_bytes(data)
        return path

    def send_file(self,
                  source            : Path,
                  method            : str,
                  *,
                  password_required : bool,
                  ) -> None:
        """Select a Source file through Passthrough with the specified user response."""
        name = source.relative_to(self.session.working_dirs[User.Alice])
        run_action(self.session, User.Alice, 'send_passthrough', file_name=str(name), method=method,
                   enabled=password_required)

    def test_passthrough_obeys_my_saved_password_rule_and_keeps_both_files_with_the_same_name(self) -> None:
        """Deliver both versions and open the Destination directory under either password rule."""
        session     = self.session
        first       = self.source_file('first/local document.bin', seed=1)
        second      = self.source_file('second/local document.bin', seed=2)
        destination = session.working_dirs[User.Alice] / 'tfc' / 'from_source_computer'

        self.send_file(first, 'send', password_required=True)
        self.assertEqual((destination / first.name).read_bytes(), first.read_bytes())

        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='auth_passthrough', enabled=False)
        run_action(session, User.Alice, 'save_settings_changes')
        session.restart()

        self.send_file(second, 'send', password_required=False)
        self.assertEqual({path.name: path.read_bytes() for path in destination.iterdir()},
                         {first.name: first.read_bytes(), f'{second.name}.0': second.read_bytes()})

    def test_passthrough_keeps_the_file_on_source_when_password_or_approval_is_missing(self) -> None:
        """Reject a wrong password and leave Destination untouched after either cancellation."""
        source = self.source_file('keep on Source.bin', seed=3)
        before = source.read_bytes()
        for method in ('wrong-password', 'cancel-picker', 'decline'):
            with self.subTest(action=method):
                self.send_file(source, method, password_required=True)
                self.assertEqual(source.read_bytes(), before)

    def test_passthrough_reports_a_file_over_my_size_limit_without_opening_destination(self) -> None:
        """Reject a file over Maximum decompressed file size before creating a Destination copy."""
        session = self.session
        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_numeric_setting', setting='max_decompress_size_mb', value=1)
        run_action(session, User.Alice, 'save_settings_changes')

        source = session.working_dirs[User.Alice] / 'over the size limit.bin'
        with source.open('wb') as file:
            file.truncate(1_000_001)
        self.send_file(source, 'oversized', password_required=True)

    def test_passthrough_is_blocked_during_traffic_masking_and_works_after_masking_is_disabled(self) -> None:
        """Block delivery during masking, then send the exact bytes to the local Destination Computer."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
            run_action(session, side, 'open_settings_dialog')
            for setting in ('tm_static_delay', 'tm_random_delay'):
                run_action(session, side, 'edit_numeric_setting', setting=setting, value=0.1)
            run_action(session, side, 'save_settings_changes')
        # The sender processes read their masking delays at startup.
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'set_traffic_masking', enabled=True)
            run_action(session, side, 'check_settings_masking_state', enabled=True)

        source      = self.source_file('local file during Traffic Masking.bin', seed=4)
        destination = session.working_dirs[User.Alice] / 'tfc' / 'from_source_computer'
        run_action(session, User.Alice, 'reject_passthrough_during_masking')

        text = 'A masked chat message after Passthrough was blocked'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
        for side in session.sides:
            run_action(session, side, 'check_no_contact_file_transfer')
            run_action(session, side, 'check_settings_masking_state', enabled=True)
            self.assertFalse((session.working_dirs[side] / 'Downloads' / 'tfc' / 'declassified').exists())
        self.assertFalse(destination.exists())

        for side in session.sides:
            run_action(session, side, 'set_traffic_masking', enabled=False)
            run_action(session, side, 'check_settings_masking_state', enabled=False)
        self.send_file(source, 'send', password_required=True)
        self.assertEqual({path.name: path.read_bytes() for path in destination.iterdir()},
                         {source.name: source.read_bytes()})
        self.assertFalse((session.working_dirs[User.Bob] / 'tfc' / 'from_source_computer').exists())


if __name__ == '__main__':
    unittest.main()
