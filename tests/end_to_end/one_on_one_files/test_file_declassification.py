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


class TestFileDeclassification(unittest.TestCase):
    """Approve plaintext exports explicitly and preserve files when users stop or storage fails."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore an isolated Alice/Bob friendship with each Relay's own home directory."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def source_file(self, name: str) -> Path:
        """Create a binary source file containing bytes that text conversion would corrupt."""
        path = self.session.working_dirs[User.Alice] / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes(range(256)) * 3 + name.encode() + b'\x00\r\n\xff')
        return path

    def select_source(self, name: str) -> None:
        """Start from the menu, authenticate, and leave the real warning pending."""
        run_action(self.session, User.Alice, 'open_declassification')
        run_action(self.session, User.Alice, 'choose_declassification_file', file_name=name)

    def check_messaging(self) -> None:
        """Deliver fresh messages in both directions after the file operation."""
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can still chat after {self._testMethodName}'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_export_a_file_and_keep_both_copies_when_another_file_has_the_same_name(self) -> None:
        """Save exact plaintext bytes at Relay with distinct numeric suffixes and no peer export."""
        session = self.session
        first   = self.source_file('first/exported document.bin')
        second  = self.source_file('second/exported document.bin')
        self.assertNotEqual(first.read_bytes(), second.read_bytes())
        for index, source in enumerate((first, second)):
            name = str(source.relative_to(session.working_dirs[User.Alice]))
            self.select_source(name)
            run_action(session, User.Alice, 'answer_declassification_warning', method='confirm')
            run_action(session, User.Alice, 'check_declassified_file', file_name=f'{source.name}.{index}')
        destination = session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'declassified'
        self.assertEqual({path.name: path.read_bytes() for path in destination.iterdir()},
                         {f'{first.name}.0': first.read_bytes(), f'{second.name}.1': second.read_bytes()})
        self.assertFalse((session.working_dirs[User.Bob] / 'Downloads' / 'tfc' / 'declassified').exists())
        self.check_messaging()

    def test_keep_the_file_on_source_when_authentication_or_file_selection_is_canceled(self) -> None:
        """Reject a wrong password and Cancel, then cancel a correctly authenticated picker."""
        session = self.session
        source  = self.source_file('stay on source.bin')
        before  = source.read_bytes()
        run_action(session, User.Alice, 'open_declassification')
        run_action(session, User.Alice, 'reject_declassification_authentication')
        run_action(session, User.Alice, 'check_declassification_not_exported')
        run_action(session, User.Alice, 'open_declassification')
        run_action(session, User.Alice, 'choose_declassification_file', method='cancel')
        run_action(session, User.Alice, 'check_declassification_not_exported')
        self.assertEqual(source.read_bytes(), before)
        self.check_messaging()

    def test_declassify_obeys_my_saved_password_rule_and_always_asks_before_exporting(self) -> None:
        """Reopen both rules, reject the wrong password, and export only after Yes."""
        session = self.session
        source  = self.source_file('export with saved password rule.bin')
        before  = source.read_bytes()
        for index, password_required in enumerate((True, False)):
            with self.subTest(password_required=password_required):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_declassify', enabled=password_required)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()

                if password_required:
                    run_action(session, User.Alice, 'open_declassification')
                    run_action(session, User.Alice, 'reject_declassification_authentication')
                    run_action(session, User.Alice, 'check_declassification_not_exported')
                    self.select_source(source.name)
                else:
                    run_action(session, User.Alice, 'choose_declassification_file', file_name=source.name,
                               method='without-password')

                destination = session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'declassified'
                exported    = destination / f'{source.name}.{index}'
                self.assertFalse(exported.exists())
                run_action(session, User.Alice, 'answer_declassification_warning', method='confirm')
                run_action(session, User.Alice, 'check_declassified_file', file_name=exported.name)
                self.assertEqual(exported.read_bytes(), before)

    def test_keep_the_file_on_source_when_the_warning_is_declined_closed_or_help_is_read(self) -> None:
        """Require approval after Cancel, closing the warning, or reading its help."""
        session = self.session
        source  = self.source_file('warning needs approval.bin')
        before  = source.read_bytes()
        for method in ('cancel', 'close', 'help'):
            with self.subTest(action=method):
                self.select_source(source.name)
                run_action(session, User.Alice, 'answer_declassification_warning', method=method)
                run_action(session, User.Alice, 'check_declassification_not_exported')
                self.assertEqual(source.read_bytes(), before)
        self.check_messaging()

    def test_show_an_error_when_the_selected_file_disappears_and_allow_another_export(self) -> None:
        """Fail the real source read without queuing plaintext, then export a new file successfully."""
        session = self.session
        source  = self.source_file('removed before approval.bin')
        self.select_source(source.name)
        run_action(session, User.Alice, 'answer_declassification_warning', method='read-error', file_name=source.name)
        run_action(session, User.Alice, 'check_declassification_not_exported')
        self.assertFalse(source.exists())
        replacement = self.source_file('replacement after read error.bin')
        self.select_source(replacement.name)
        run_action(session, User.Alice, 'answer_declassification_warning', method='confirm')
        run_action(session, User.Alice, 'check_declassified_file', file_name=f'{replacement.name}.0')
        exported = session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'declassified' / f'{replacement.name}.0'
        self.assertEqual(exported.read_bytes(), replacement.read_bytes())
        self.check_messaging()

    def test_show_a_relay_error_when_the_export_cannot_be_saved_and_allow_a_retry(self) -> None:
        """Report a real destination failure without claiming success or damaging Source's file."""
        session     = self.session
        source      = self.source_file('retry after storage error.bin')
        destination = session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'declassified'
        destination.parent.mkdir(parents=True)
        destination.write_bytes(b'A file blocks creation of the export directory')
        before = source.read_bytes()
        self.select_source(source.name)
        run_action(session, User.Alice, 'answer_declassification_warning', method='confirm')
        run_action(session, User.Alice, 'check_declassification_write_failure')
        self.assertEqual(destination.read_bytes(), b'A file blocks creation of the export directory')
        self.assertEqual(source.read_bytes(), before)
        destination.unlink()
        self.select_source(source.name)
        run_action(session, User.Alice, 'answer_declassification_warning', method='confirm')
        run_action(session, User.Alice, 'check_declassified_file', file_name=f'{source.name}.0')
        self.assertEqual((destination / f'{source.name}.0').read_bytes(), before)
        self.check_messaging()


if __name__ == '__main__':
    unittest.main()
