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

import time
import unittest

from pathlib import Path

from src.common.statics import RelayLimits
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestFileClassification(unittest.TestCase):
    """Import only approved, complete files and retain messaging after rejected uploads."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob installations with separate home directories."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')

    def relay_file(self, name: str) -> Path:
        """Create a binary file large enough to require at least three import fragments."""
        path = self.session.working_dirs[User.Alice] / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = bytes(range(256)) * (RelayLimits.FILE_FRAGMENT_SIZE // 128) + name.encode() + b'\x00\r\n\xff'
        path.write_bytes(data)
        return path

    def request_file(self) -> None:
        """Request from Source and wait for Receiver to process the preceding authorization."""
        session = self.session
        run_action(session, User.Alice, 'request_classification')
        # Sending waits for Alice's Receiver too, providing a barrier after the authorization command.
        text = f'Classification authorization reached Receiver {time.monotonic_ns()}'
        run_action(session, User.Alice, 'send_message', text=text)
        run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)

    def select_file(self, source: Path) -> None:
        """Choose the Relay file and leave its explicit approval pending."""
        self.request_file()
        name = str(source.relative_to(self.session.working_dirs[User.Alice]))
        run_action(self.session, User.Alice, 'choose_classification_file', file_name=name)

    def approve_file(self, source: Path) -> None:
        """Request, select, and explicitly approve a normal upload."""
        self.select_file(source)
        run_action(self.session, User.Alice, 'answer_classification_approval', method='confirm')

    def check_saved_file(self, source: Path) -> None:
        """Require the exact saved basename and bytes at Receiver's import destination."""
        stored_name = f'{source.name}.0'
        run_action(self.session, User.Alice, 'check_classified_file', file_name=stored_name)
        destination = self.session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'classified'
        self.assertEqual((destination / stored_name).read_bytes(), source.read_bytes())

    def check_messaging(self) -> None:
        """Deliver fresh messages in both directions after the classification workflow."""
        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can still chat after {self._testMethodName}'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)

    def test_classifying_a_file_obeys_my_saved_password_rule(self) -> None:
        """Open Relay's file picker only after approval and import the selected bytes."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_classify', enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')

                source = self.relay_file(f'{phase} classified document.bin')
                run_action(session, User.Alice, 'request_classification', method='check_password_policy', enabled=enabled)
                text = f'{phase} classification authorization reached Receiver'
                run_action(session, User.Alice, 'send_message', text=text)
                run_action(session, User.Bob, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, User.Alice, 'choose_classification_file', file_name=source.name)
                run_action(session, User.Alice, 'answer_classification_approval', method='confirm')
                self.check_saved_file(source)

    def test_import_a_large_file_and_keep_both_files_when_their_names_match(self) -> None:
        """Approve multi-fragment uploads and preserve both exact versions with numeric suffixes."""
        session = self.session
        first   = self.relay_file('first/classified document.bin')
        second  = self.relay_file('second/classified document.bin')
        self.assertNotEqual(first.read_bytes(), second.read_bytes())
        for index, source in enumerate((first, second)):
            self.approve_file(source)
            run_action(session, User.Alice, 'check_classified_file', file_name=f'{source.name}.{index}')
        destination = session.working_dirs[User.Alice] / 'Downloads' / 'tfc' / 'classified'
        self.assertEqual({path.name: path.read_bytes() for path in destination.iterdir()},
                         {f'{first.name}.0': first.read_bytes(), f'{second.name}.1': second.read_bytes()})
        self.assertFalse((session.working_dirs[User.Bob] / 'Downloads' / 'tfc' / 'classified').exists())
        self.check_messaging()

    def test_cancel_file_selection_or_decline_or_close_approval_without_allowing_a_later_upload(self) -> None:
        """Cancel at each Relay prompt and reject a full upload using its canceled token."""
        session = self.session
        source  = self.relay_file('canceled upload.bin')
        for method in ('picker', 'cancel', 'close'):
            with self.subTest(action=method):
                self.request_file()
                run_action(session, User.Alice, 'choose_classification_file', file_name=source.name,
                           method='cancel' if method == 'picker' else 'select')
                if method != 'picker':
                    run_action(session, User.Alice, 'answer_classification_approval', method=method)
                run_action(session, User.Alice, 'check_classification_not_imported')
                run_action(session, User.Alice, 'replay_classification', file_name=source.name)
                run_action(session, User.Alice, 'check_classification_not_imported')
        self.check_messaging()

    def test_a_new_request_replaces_the_old_picker_or_approval_and_rejects_the_old_upload(self) -> None:
        """Accept the latest Source request while refusing complete files from superseded prompts."""
        session = self.session
        old     = self.relay_file('superseded upload.bin')
        for stage in ('picker', 'approval'):
            with self.subTest(prompt=stage):
                self.request_file()
                if stage == 'approval':
                    run_action(session, User.Alice, 'choose_classification_file', file_name=old.name)
                self.request_file()
                run_action(session, User.Alice, 'replay_classification', file_name=old.name, method='previous')
                names = [] if stage == 'picker' else ['latest picker.bin.0']
                run_action(session, User.Alice, 'check_classification_not_imported', order=names)
                current = self.relay_file(f'latest {stage}.bin')
                run_action(session, User.Alice, 'choose_classification_file', file_name=current.name)
                run_action(session, User.Alice, 'answer_classification_approval', method='confirm')
                self.check_saved_file(current)
        self.check_messaging()

    def test_ignore_files_that_were_never_requested_and_do_not_reuse_a_completed_approval(self) -> None:
        """Refuse an unsolicited upload and a full replay after one authorized file is saved."""
        session = self.session
        source  = self.relay_file('requested once.bin')
        run_action(session, User.Alice, 'replay_classification', file_name=source.name, method='unsolicited')
        run_action(session, User.Alice, 'check_classification_not_imported')
        self.approve_file(source)
        self.check_saved_file(source)
        run_action(session, User.Alice, 'replay_classification', file_name=source.name)
        run_action(session, User.Alice, 'check_classification_not_imported', order=[f'{source.name}.0'])
        self.check_messaging()

    def test_do_not_save_a_file_when_a_fragment_is_corrupted(self) -> None:
        """Show the reassembly error, consume authorization, and reject a later intact replay."""
        self.reject_damaged_upload('corrupt', 'Classified file reassembly checksum failed.')

    def test_do_not_save_a_file_when_two_copies_of_a_fragment_disagree(self) -> None:
        """Show the conflicting-fragment error and refuse the resulting corrupt reassembly."""
        self.reject_damaged_upload('conflicting', 'Conflicting classified file fragment.')

    def test_do_not_save_an_incomplete_file_or_accept_its_fragments_after_cancellation(self) -> None:
        """Leave an incomplete upload unsaved, then cancel and reject an intact replay."""
        self.reject_damaged_upload('missing', '')

    def test_do_not_save_a_file_when_its_contents_differ_from_the_approved_file(self) -> None:
        """Reject intact reassembly when its bytes do not match the selected file's commitment."""
        self.reject_damaged_upload('hash-mismatch', 'Classified file did not match its pinned hash.')

    def reject_damaged_upload(self,
                              method : str,
                              error  : str,
                              ) -> None:
        """Deliver a damaged upload, observe no file, then recover through a new approval."""
        session = self.session
        source  = self.relay_file(f'{method} upload.bin')
        self.select_file(source)
        run_action(session, User.Alice, 'answer_classification_approval', method=method)
        if error:
            run_action(session, User.Alice, 'check_classification_error', text=error)
        run_action(session, User.Alice, 'check_classification_not_imported', text=error)
        if method == 'missing':
            # Relay has completed its approval, so request and cancel a new prompt to retire the partial import.
            self.request_file()
            run_action(session, User.Alice, 'choose_classification_file', method='cancel')
            replay_method = 'previous'
        else:
            replay_method = 'latest'
        run_action(session, User.Alice, 'replay_classification', file_name=source.name, method=replay_method)
        run_action(session, User.Alice, 'check_classification_not_imported')
        run_action(session, User.Alice, 'prepare_settings_contact')
        self.approve_file(source)
        self.check_saved_file(source)
        self.check_messaging()

    def test_show_a_relay_read_error_without_saving_a_file_and_allow_another_selection(self) -> None:
        """Delete the selected file before approval and keep Relay's failure visible."""
        session = self.session
        source  = self.relay_file('removed before classification.bin')
        self.select_file(source)
        run_action(session, User.Alice, 'answer_classification_approval', method='read-error', file_name=source.name)
        run_action(session, User.Alice, 'check_classification_not_imported', method='read-error')
        self.assertFalse(source.exists())
        replacement = self.relay_file('replacement classification.bin')
        run_action(session, User.Alice, 'replay_classification', file_name=replacement.name)
        run_action(session, User.Alice, 'check_classification_not_imported')
        self.approve_file(replacement)
        self.check_saved_file(replacement)
        self.check_messaging()


if __name__ == '__main__':
    unittest.main()
