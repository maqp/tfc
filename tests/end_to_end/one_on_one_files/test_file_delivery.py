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
from tests.end_to_end.common.file_steps import FILE_BYTES
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.statics import MsgDir, User


class TestDirectFileDelivery(unittest.TestCase):
    """Deliver exact direct attachments and reveal their saved paths from real links."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore this test's Alice/Bob installations and enable both incoming file routes."""
        self.session = load_test_users(self, sides=(User.Alice, User.Bob))

        for side in self.session.sides:
            run_action(self.session, side, 'prepare_settings_contact')
            run_action(self.session, side, 'save_contact_option', setting='file_reception', enabled=True)

    def test_send_files_and_open_received_file_links(self) -> None:
        """Observe real progress, exact saved bytes, and clickable links in both directions."""
        session = self.session
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(sender=sender):
                name = f'{sender} received attachment.bin'
                run_action(session, receiver, 'watch_incoming_file')
                run_action(session, sender, 'send_file', file_name=name)
                run_action(session, receiver, 'check_file', file_name=name)
                run_action(session, receiver, 'open_received_file_link', file_name=name)

    def test_sending_an_attachment_obeys_my_saved_password_rule(self) -> None:
        """Reject a canceled selection and deliver only files approved under the saved rule."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_send_file', enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                session.restart()
                for side in session.sides:
                    run_action(session, side, 'prepare_settings_contact')

                rejected = f'{phase} canceled attachment.bin'
                approved = f'{phase} approved attachment.bin'
                if enabled:
                    run_action(session, User.Alice, 'send_file', file_name=rejected, method='reject_file_password')
                run_action(session, User.Bob, 'watch_incoming_file')
                run_action(session, User.Alice, 'send_file', file_name=approved, method='check_password_policy',
                           enabled=enabled)
                run_action(session, User.Bob, 'check_file', file_name=approved)
                if enabled:
                    run_action(session, User.Bob, 'check_file_cancelled', file_name=rejected)

    def test_sending_the_same_filename_again_keeps_the_existing_received_copy(self) -> None:
        """Save a second copy of a long attachment name with its own numeric suffix."""
        session = self.session
        name    = 'é' * 124 + 'a.bin'
        first   = f'{name}.0'
        second  = f'{name}.1'

        run_action(session, User.Bob, 'watch_incoming_file')
        run_action(session, User.Alice, 'send_file', file_name=name)
        run_action(session, User.Bob, 'check_file', file_name=name)

        received    = session.working_dirs[User.Bob] / 'external_files' / 'received_files'
        original,   = received.rglob(first)
        edited_copy = b'Recipient edited the first downloaded copy'
        original.write_bytes(edited_copy)

        run_action(session, User.Bob, 'watch_incoming_file')
        run_action(session, User.Alice, 'send_file', file_name=name)
        run_action(session, User.Bob, 'check_file', file_name=name, value=second)
        self.assertCountEqual(received.rglob(f'{name}.*'), [original, original.with_name(second)])
        self.assertEqual(original.read_bytes(), edited_copy)
        self.assertEqual(original.with_name(second).read_bytes(), FILE_BYTES)

    def test_send_messages_and_confirm_files_with_traffic_masking_enabled(self) -> None:
        """Keep masked chat working while canceling or approving file confirmations."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'open_settings_dialog')
            run_action(session, side, 'edit_bool_setting', setting='confirm_tm_files', enabled=True)
            run_action(session, side, 'edit_bool_setting', setting='auth_traffic_masking', enabled=True)
            for setting in ('tm_static_delay', 'tm_random_delay'):
                run_action(session, side, 'edit_numeric_setting', setting=setting, value=0.1)
            run_action(session, side, 'save_settings_changes')
        # Sender processes read their masking delays at startup.
        session.restart()
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
            run_action(session, side, 'set_traffic_masking', enabled=True)
            run_action(session, side, 'check_settings_masking_state', enabled=True)
        for sender, receiver in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            with self.subTest(sender=sender):
                canceled = f'{sender}-masked-confirmation-canceled.bin'
                accepted = f'{sender}-masked-confirmation-accepted.bin'
                text     = f'{sender} masked message after canceled file confirmation'
                run_action(session, sender, 'open_settings_file_confirmation', file_name=canceled)
                run_action(session, sender, 'act_settings_file_confirmation', file_name=canceled, enabled=False)
                run_action(session, sender, 'send_message', text=text)
                run_action(session, receiver, 'check_message', text=text, direction=MsgDir.Incoming)
                run_action(session, receiver, 'check_file_cancelled', file_name=canceled)
                run_action(session, sender, 'open_settings_file_confirmation', file_name=accepted)
                run_action(session, sender, 'act_settings_file_confirmation', file_name=accepted, enabled=True)
                run_action(session, receiver, 'check_masked_file_received', file_name=accepted)
                run_action(session, receiver, 'open_received_file_link', file_name=accepted)
                run_action(session, sender, 'check_settings_masking_state', enabled=True)

        snapshot = 'attachment edited while Queue File is open.bin'
        run_action(session, User.Alice, 'open_settings_file_confirmation', file_name=snapshot)
        # An external edit while confirmation is open must not change the queued bytes or displayed size.
        (session.working_dirs[User.Alice] / snapshot).write_bytes(b'Edited after the delivery estimate')
        run_action(session, User.Alice, 'act_settings_file_confirmation', file_name=snapshot, enabled=True,
                   value='512.0B')
        run_action(session, User.Bob, 'check_masked_file_received', file_name=snapshot)
        run_action(session, User.Bob, 'open_received_file_link', file_name=snapshot)

        protected = 'attachment approved with my master password.bin'
        run_action(session, User.Alice, 'send_file', file_name=protected, method='check_password_policy', enabled=True)
        run_action(session, User.Bob, 'check_masked_file_received', file_name=protected)

        for side in session.sides:
            run_action(session, side, 'set_traffic_masking', enabled=False)
            run_action(session, side, 'check_settings_masking_state', enabled=False)


class TestReceivedFileLocation(unittest.TestCase):
    """Find an attachment from a conversation between two new installations."""

    def test_open_file_location_selects_my_received_attachment_until_i_remove_it(self) -> None:
        """Select a file with spaces, Unicode, and URL punctuation by its exact saved name."""
        session = self.enterContext(FunctionalitySession(group=True, settings=True))
        for side in session.sides:
            run_action(session, side, 'prepare_settings_contact')
        run_action(session, User.Bob, 'save_contact_option', setting='file_reception', enabled=True)

        name = 'café #1 and %23.bin'
        run_action(session, User.Bob, 'watch_incoming_file')
        run_action(session, User.Alice, 'send_file', file_name=name)
        run_action(session, User.Bob, 'check_file', file_name=name)
        run_action(session, User.Bob, 'open_received_file_link', file_name=name, method='file_location')


if __name__ == '__main__':
    unittest.main()
