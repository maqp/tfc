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

from src.common.statics import LOGIN_DATABASE_MARKER, RelayLimits, TFCDatabaseFileName
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestDirectFilePolicy(unittest.TestCase):
    """Apply incoming-file, queue-cancellation, and size policies independently of chat."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore isolated Alice/Bob installations with incoming files enabled."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_turn_off_incoming_files_without_blocking_messages(self) -> None:
        """Reject each incoming file at Receiver while chat and re-enabled files still work."""
        session = self.session
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(receiver=receiver):
                blocked  = f'{sender}-incoming-files-disabled.bin'
                accepted = f'{sender}-incoming-files-restored.bin'
                text     = f'{sender} message while {receiver} refuses incoming files'
                reply    = f'{receiver} reply while incoming files are disabled'
                run_action(session, receiver, 'save_contact_option', setting='file_reception', enabled=False)
                run_action(session, receiver, 'watch_blocked_file')
                run_action(session, sender, 'send_file', file_name=blocked)
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, receiver, 'send_message', text=reply)
                run_action(session, sender, 'check_message', text=reply, direction=MsgDir.Incoming)
                run_action(session, receiver, 'check_file_blocked', file_name=blocked)
                run_action(session, receiver, 'save_contact_option', setting='file_reception', enabled=True)
                run_action(session, receiver, 'watch_incoming_file')
                run_action(session, sender, 'send_file', file_name=accepted)
                run_action(session, receiver, 'check_file', file_name=accepted)
                run_action(session, receiver, 'check_file_cancelled', file_name=blocked)

    def test_manually_accept_and_reject_incoming_files(self) -> None:
        """Write exact bytes after accepting and discard a rejected file from Receiver."""
        session = self.session
        run_action(session, User.Bob, 'save_contact_option', setting='file_reception', method='manual')

        rejected = 'manual-reject.bin'
        run_action(session, User.Alice, 'send_file', file_name=rejected)
        run_action(session, User.Bob, 'decide_incoming_file', file_name=rejected, enabled=False)
        run_action(session, User.Bob, 'check_file_cancelled', file_name=rejected)

        accepted = 'manual-accept.bin'
        run_action(session, User.Bob, 'watch_incoming_file')
        run_action(session, User.Alice, 'send_file', file_name=accepted)
        run_action(session, User.Bob, 'decide_incoming_file', file_name=accepted, enabled=True)
        run_action(session, User.Bob, 'check_file', file_name=accepted)

    def test_clear_histories_discards_files_awaiting_approval(self) -> None:
        """Remove a pending approval from Receiver without saving the file."""
        session = self.session
        name    = 'clear-pending-approval.bin'
        text    = 'Bob sends a chat message before clearing packet history'
        run_action(session, User.Bob, 'save_contact_option', setting='file_reception', method='manual')
        run_action(session, User.Bob, 'send_message', text=text)
        run_action(session, User.Alice, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'send_file', file_name=name)
        run_action(session, User.Bob, 'check_pending_incoming_file', file_name=name, enabled=True)
        run_action(session, User.Bob, 'check_packet_history_policy', enabled=True, method='clear')
        run_action(session, User.Bob, 'check_pending_incoming_file', file_name=name, enabled=False)
        run_action(session, User.Bob, 'check_file_cancelled', file_name=name)

    def test_cancel_queued_file_without_delivering_it(self) -> None:
        """Cancel queued masked files and retain ordered chat and subsequent file delivery."""
        session = self.session
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(sender=sender):
                canceled = f'{sender}-queued-file-canceled.bin'
                accepted = f'{sender}-file-after-queue-cancellation.bin'
                text     = f'{sender} masked message after queued file cancellation'
                run_action(session, sender, 'set_traffic_masking', enabled=True)
                run_action(session, sender, 'send_file', file_name=canceled)
                run_action(session, sender, 'cancel_queued_file')
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, receiver, 'check_file_cancelled', file_name=canceled)
                run_action(session, sender, 'set_traffic_masking', enabled=False)
                run_action(session, receiver, 'watch_incoming_file')
                run_action(session, sender, 'send_file', file_name=accepted)
                run_action(session, receiver, 'check_file', file_name=accepted)
                run_action(session, receiver, 'check_file_cancelled', file_name=canceled)

    def test_reject_incoming_files_larger_than_file_size_limit(self) -> None:
        """Reject a compressed two-megabyte file at 1 MB, then accept exact bytes at 3 MB."""
        session = self.session
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(receiver=receiver):
                rejected = f'{sender}-oversized-file-rejected.bin'
                accepted = f'{sender}-size-limit-file-accepted.bin'
                text     = f'{sender} message after oversized attachment'
                run_action(session, receiver, 'open_settings_dialog')
                run_action(session, receiver, 'edit_numeric_setting', setting='max_decompress_size_mb', value=1)
                run_action(session, receiver, 'save_settings_changes')
                run_action(session, receiver, 'check_setting_owner', which='receiver',
                           setting='max_decompress_size_mb', value=1)
                run_action(session, receiver, 'watch_incoming_file')
                run_action(session, sender, 'send_limit_file', file_name=rejected)
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, receiver, 'check_limit_file', file_name=rejected, enabled=False)
                run_action(session, receiver, 'open_settings_dialog')
                run_action(session, receiver, 'edit_numeric_setting', setting='max_decompress_size_mb', value=3)
                run_action(session, receiver, 'save_settings_changes')
                run_action(session, receiver, 'check_setting_owner', which='receiver',
                           setting='max_decompress_size_mb', value=3)
                run_action(session, sender, 'send_limit_file', file_name=accepted)
                run_action(session, receiver, 'check_limit_file', file_name=accepted, enabled=True)
                run_action(session, receiver, 'check_file_cancelled', file_name=rejected)

    def test_selecting_database_files_or_an_oversized_attachment_sends_nothing(self) -> None:
        """Reject protected selections with and without Traffic Masking, then deliver a regular file."""
        session = self.session
        source  = session.working_dirs[User.Alice] / 'attachment samples'
        source.mkdir()

        backup  = source / TFCDatabaseFileName.TX_CONTACTS
        renamed = source / 'attachment renamed login.bin'
        hard    = source / 'attachment hard link.bin'
        symlink = source / 'attachment symlink.bin'
        large   = source / 'attachment over size limit.bin'

        backup.write_bytes(b'Synthetic database backup')
        renamed.write_bytes(LOGIN_DATABASE_MARKER + b'Synthetic login contents')
        hard.hardlink_to(backup)
        symlink.symlink_to(backup)
        with large.open('wb') as stream:
            stream.truncate(RelayLimits.MAX_FILE_SIZE + 1)

        database_error: str = "Error: Can't send TFC database."

        limit_mib = RelayLimits.MAX_FILE_SIZE // 1024 ** 2
        rejected  = [(path, database_error) for path in (backup, renamed, hard, symlink)]
        rejected.append((large, f'Error: File is too large (maximum {limit_mib} MiB).'))

        run_action(session, User.Alice, 'open_settings_dialog')
        run_action(session, User.Alice, 'edit_bool_setting', setting='confirm_tm_files', enabled=True)
        run_action(session, User.Alice, 'save_settings_changes')
        for masked in (False, True):
            if masked:
                run_action(session, User.Alice, 'set_traffic_masking', enabled=True)
            for path, error in rejected:
                with self.subTest(traffic_masking=masked, selection=path.name):
                    run_action(session, User.Alice, 'reject_attachment', text=error, file_name=str(path))
            accepted = f'attachment after rejected selections {masked}.bin'
            self.check_attachment_delivery(accepted, masked=masked)
            for path, _ in rejected:
                run_action(session, User.Bob, 'check_file_cancelled', file_name=path.name)

    def test_selecting_an_invalid_or_too_long_filename_sends_nothing(self) -> None:
        """Reject an invisible character and a name too long to add Receiver's save suffix."""
        session  = self.session
        source   = session.working_dirs[User.Alice]
        rejected = (
            ('invisible\u200bcharacter.bin', 'Error: File name is invalid.'),
            ('é' * 127, 'Error: File name is too long.'),
        )
        for name, error in rejected:
            (source / name).write_bytes(b'Test attachment')
            with self.subTest(filename=name):
                run_action(session, User.Alice, 'reject_attachment', file_name=name, text=error)
        self.check_attachment_delivery('attachment after invalid names.bin', masked=False)
        for name, _ in rejected:
            run_action(session, User.Bob, 'check_file_cancelled', file_name=name)

    def test_switching_profiles_while_choosing_an_attachment_aborts_the_send(self) -> None:
        """Discard a late file selection and allow a new selection after returning to Main."""
        session  = self.session
        rejected = 'attachment chosen after switching profiles.bin'
        (session.working_dirs[User.Alice] / rejected).write_bytes(b'Test attachment')
        run_action(session, User.Alice, 'create_navigation_profile', text='Work')
        run_action(session, User.Alice, 'prepare_settings_contact')
        run_action(session, User.Alice, 'reject_attachment', file_name=rejected, profile='Work',
                   text='File selection aborted: the active profile changed.')
        run_action(session, User.Alice, 'prepare_settings_contact')
        self.check_attachment_delivery('attachment after returning to Main.bin', masked=False)
        run_action(session, User.Bob, 'check_file_cancelled', file_name=rejected)

    def check_attachment_delivery(self,
                                  name   : str,
                                  *,
                                  masked : bool,
                                  ) -> None:
        """Deliver a valid attachment to Bob after Transmitter rejects a selection."""
        session = self.session
        if not masked:
            run_action(session, User.Bob, 'watch_incoming_file')
        run_action(session, User.Alice, 'send_file', file_name=name)
        check_file = 'check_masked_file_received' if masked else 'check_file'
        run_action(session, User.Bob, check_file, file_name=name)


if __name__ == '__main__':
    unittest.main()
