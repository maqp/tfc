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

import os
import time
import unittest

from unittest.mock import patch

from tests.end_to_end.common.e2e_settings import NETWORK_STATE_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.blocking_checks import deliver_file
from tests.end_to_end.common.file_steps import FILE_BYTES
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestReceiveRecovery(unittest.TestCase):
    """Keep incoming chat and attachments usable through interrupted delivery."""

    @staticmethod
    def open_conversations(session: FunctionalitySession) -> None:
        """Open the direct conversation on both of the original endpoints."""
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)

    def load_users(self, fault: str, *, other_contact: bool = False) -> FunctionalitySession:
        """Restore the existing contacts, with the requested fault on Alice's stack."""
        sides = (User.Alice, User.Bob, User.Chuck) if other_contact else (User.Alice, User.Bob)
        with patch.dict(os.environ, {'TFC_E2E_RECEIVE_RECOVERY': fault}):
            session = load_test_users(self, sides=sides)
        self.open_conversations(session)
        run_action(session, User.Alice, 'save_contact_option', setting='file_reception', enabled=True)
        return session

    def test_receiving_an_attachment_with_the_first_piece_late_saves_the_complete_file(self) -> None:
        """Assemble and display the exact attachment even when its first piece arrives last."""
        session = self.load_users('reordered')
        name    = 'Attachment with its first piece delayed.bin'
        deliver_file(session, User.Bob, User.Alice, name)
        run_action(session, User.Alice, 'open_received_file_link', file_name=name)

    def test_an_attachment_finishes_downloading_while_receiver_display_updates_are_paused(self) -> None:
        """Save the whole attachment with progress events waiting, then display its link."""
        session  = self.load_users('paused')
        name     = 'Attachment received while display updates are paused.bin'
        received = session.working_dirs[User.Alice] / 'external_files' / 'received_files'

        run_action(session, User.Alice, 'watch_incoming_file')
        run_action(session, User.Alice, 'pause_receiver_conversation_refresh')
        run_action(session, User.Bob, 'send_file', file_name=name)

        deadline = time.monotonic() + NETWORK_STATE_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            session.check_workers()
            if any(path.read_bytes() == FILE_BYTES for path in received.rglob(f'{name}.*')):
                break
            time.sleep(0.1)
        else:
            self.fail('Receiver did not save the complete attachment while display updates were paused')

        run_action(session, User.Alice, 'resume_receiver_after_file_progress_queue_fills')
        run_action(session, User.Alice, 'check_file', file_name=name)

    def test_a_damaged_message_is_discarded_and_the_next_message_still_arrives(self) -> None:
        """Record a validation error without displaying the damaged message in the chat."""
        session = self.load_users('message')
        damaged = 'Bob message damaged on its way to Receiver'
        fresh   = 'Bob message after the damaged delivery'

        (session.shared / 'alice.corrupt_next_message').touch()
        run_action(session, User.Bob, 'send_message', text=damaged)
        run_action(session, User.Alice, 'wait_for_receiver_system_message',
                   text='Received packet payload failed validation')
        run_action(session, User.Bob, 'send_message', text=fresh)
        run_action(session, User.Alice, 'check_message', text=fresh, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_message_absent', text=damaged)

    def test_an_incomplete_attachment_stays_hidden_and_can_be_resent_after_reopening(self) -> None:
        """Hit the file-fragment limit, receive another contact's message, then retry the file."""
        session = self.load_users('cache', other_contact=True)
        name    = 'Attachment interrupted by the fragment limit.bin'

        run_action(session, User.Bob, 'send_file', file_name=name)
        run_action(session, User.Alice, 'wait_for_receiver_system_message', text='File fragment cache limit exceeded')
        run_action(session, User.Alice, 'check_file_cancelled', file_name=name)

        for side, peer in ((User.Alice, User.Chuck), (User.Chuck, User.Alice)):
            run_action(session, side, 'select_group_contact', which=peer)
        text = 'Chuck message while the attachment from Bob is incomplete'
        run_action(session, User.Chuck, 'send_message', text=text)
        run_action(session, User.Alice, 'check_message', text=text, direction=MsgDir.Incoming)
        run_action(session, User.Alice, 'check_file_cancelled', file_name=name)

        self.open_conversations(session)
        deliver_file(session, User.Bob, User.Alice, 'New attachment from Bob after an interrupted delivery.bin')
        run_action(session, User.Alice, 'check_file_cancelled', file_name=name)

        session.restart()
        self.open_conversations(session)
        run_action(session, User.Alice, 'check_file_cancelled', file_name=name)
        deliver_file(session, User.Bob, User.Alice, name)


if __name__ == '__main__':
    unittest.main()
