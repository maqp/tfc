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

from pathlib import Path
from unittest.mock import patch

from src.common.statics import DataDir, DBName, ProgramID
from tests.end_to_end.common.e2e_settings import DELIVERY_TIMEOUT_SECONDS, PSK_WRITE_CHECKPOINT_TIMEOUT_SECONDS
from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.hybrid_kex_worker import read_record
from tests.end_to_end.common.prepared_users import load_test_users
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


class TestPendingPSKImport(unittest.TestCase):
    """Retain the chosen PSK medium until import or an explicitly authorized replacement."""

    session: FunctionalitySession

    def setUp(self) -> None:
        """Restore Alice and Bob, then remove their friendship before creating a new pending PSK exchange."""
        with patch.dict(os.environ, {'TFC_E2E_OBSERVE_PENDING_PSK_MESSAGES': '1'}):
            self.session = load_test_users(self, sides=(User.Alice, User.Bob))
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'select_navigation_contact', profile='main', which=peer)
            run_action(self.session, side, 'remove_contact', method='gui')

    def export_psks_without_importing(self,
                                      method           : str,
                                      *,
                                      check_collisions : bool = False,
                                      check_oversized  : bool = False,
                                      ) -> None:
        """Export each user's own keys and confirm delivery to Receiver, leaving the peer PSK unimported."""
        session = self.session
        value   = 'export-collisions' if check_collisions else 'pause'
        if check_oversized:
            value = 'pause-oversized'

        alice = session.send(User.Alice, 'add_peer_psk', which=User.Bob, method=method, value=value)
        bob   = session.send(User.Bob, 'add_peer_psk', which=User.Alice, method=method, value=value)
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        self.check_delivery_type(method, pending=True)

    def check_delivery_type(self,
                            method  : str,
                            *,
                            pending : bool,
                            ) -> None:
        """Check that both computers agree on the contact type and show the expected composer restrictions."""
        for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            run_action(self.session, side, 'check_psk_delivery_type', which=peer, method=method, enabled=pending)

    def import_psks_and_chat(self, method: str) -> None:
        """Recover from rejected input, confirm import and trust, then exchange fresh messages both ways."""
        session = self.session

        alice = session.send(User.Alice, 'resume_pending_psk', which=User.Bob, method=method, value='errors')
        bob   = session.send(User.Bob, 'resume_pending_psk', which=User.Alice, method=method, value='errors')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        self.check_delivery_type(method, pending=False)
        self.exchange_messages(method)
        self.exchange_attachments('import')
        session.restart()
        self.check_delivery_type(method, pending=False)
        self.exchange_messages(f'{method} import and restart')
        self.exchange_attachments('restart')

    def exchange_attachments(self, phase: str) -> None:
        """Send real attachments both ways after the pending import has unlocked the composer."""
        session = self.session
        for side in session.sides:
            run_action(session, side, 'save_contact_option', setting='file_reception', enabled=True)
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            name = f'{sender} attachment after PSK {phase}.bin'
            run_action(session, recipient, 'watch_incoming_file')
            run_action(session, sender, 'send_file', file_name=name)
            run_action(session, recipient, 'check_file', file_name=name)

    def exchange_messages(self, phase: str) -> None:
        """Require new messages to reach the actual peer Receiver with the resulting contact keys."""
        for sender, recipient in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
            text = f'{sender} can chat after {phase} in {self._testMethodName}'
            run_action(self.session, sender, 'send_message', text=text)
            run_action(self.session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)

    def check_messages_cached_until_import(self, method: str) -> None:
        """Recover messages that reached Bob's Receiver before it had Alice's PSK."""
        self.export_psks_without_importing(method)
        session  = self.session
        awaiting = session.shared / 'bob.pending_psk_message'
        messages = ('First message sent before PSK import', 'Second message sent before PSK import')

        run_action(session, User.Alice, 'resume_pending_psk', which=User.Bob, method=method, value='import-only')
        for message in messages:
            run_action(session, User.Alice, 'send_message', text=message)
            deadline = time.monotonic() + DELIVERY_TIMEOUT_SECONDS
            # Wait until Receiver handles the datagram with the receive key still missing.
            while not awaiting.exists() and time.monotonic() < deadline:
                session.check_workers()
                time.sleep(0.02)
            self.assertTrue(awaiting.exists(), f'Bob did not receive {message!r} while the PSK was pending')
            awaiting.unlink()
            run_action(session, User.Bob, 'check_message_absent', text=message)

        run_action(session, User.Bob, 'resume_pending_psk', which=User.Alice, method=method, value='import-only')
        for message in messages:
            run_action(session, User.Bob, 'check_message', text=message, direction=MsgDir.Incoming)

    def test_receiver_caches_messages_until_file_psk_import(self) -> None:
        """Display the cached messages after importing Alice's PSK file in the same session."""
        self.check_messages_cached_until_import('file')

    def test_receiver_caches_messages_until_printed_psk_import(self) -> None:
        """Display the cached messages after importing Alice's printed PSK in the same session."""
        self.check_messages_cached_until_import('paper')

    def test_file_psk_setup_and_import_recover_missed_deliveries_and_allow_chatting(self) -> None:
        """Confirm the retried PSK setup, import through Receiver, then reopen and exchange messages."""
        self.recover_missed_psk_deliveries('file')

    def test_printed_psk_setup_and_import_recover_missed_deliveries_and_allow_chatting(self) -> None:
        """Confirm the retried printed setup, import the printouts, and chat after reopening."""
        self.recover_missed_psk_deliveries('paper')

    def test_repeated_psk_import_requests_keep_my_file_picker_and_password_open(self) -> None:
        """Keep both drafts through automatic resends, import the file, and send messages."""
        self.export_psks_without_importing('file')
        self.finish_file_psk_exchange(alice_import='repeat-import')

    def test_resizing_receiver_keeps_the_psk_password_prompt_below_the_contact_header(self) -> None:
        """Reach the PSK password after resizing, finish import, and exchange messages after reopening."""
        self.export_psks_without_importing('file')
        self.finish_file_psk_exchange(alice_import='resize-password-prompt')

    def test_repeated_psk_import_requests_keep_my_printed_key_and_accept_a_correction(self) -> None:
        """Keep the printed groups and password, reject a mistyped final group, and import the corrected key."""
        self.export_psks_without_importing('paper')
        session = self.session

        alice = session.send(User.Alice, 'resume_pending_psk', which=User.Bob, method='paper', value='repeat-import')
        bob   = session.send(User.Bob, 'resume_pending_psk', which=User.Alice, method='paper')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        run_action(session, User.Alice, 'show_system_log')
        run_action(session, User.Alice, 'wait_for_receiver_system_message', text='Imported PSKs for Bob.')
        self.check_delivery_type('paper', pending=False)
        self.exchange_messages('correcting a printed PSK')

    def test_switching_chats_before_psk_import_opens_keeps_the_new_chat_open(self) -> None:
        """Keep Chuck's chat open when Bob's deferred import request reaches Receiver."""
        session = self.session
        run_action(session, User.Alice, 'select_navigation_contact', profile='main', which=User.Chuck)
        run_action(session, User.Alice, 'remove_contact', method='gui')
        run_action(session, User.Alice, 'add_peer_psk', which=User.Chuck, method='file', value='pause')
        self.export_psks_without_importing('file')
        run_action(session, User.Alice, 'resume_pending_psk', which=User.Bob,
                   method='file', value='switch-before-import-opens')

    def recover_missed_psk_deliveries(self, method: str) -> None:
        """Complete both retried Receiver stages using the chosen PSK medium."""
        session = self.session
        run_action(session, User.Alice, 'miss_first_confirmation_delivery', method='psk-setup')
        self.export_psks_without_importing(method)
        run_action(session, User.Alice, 'check_confirmation_retries_stopped')

        run_action(session, User.Alice, 'miss_first_confirmation_delivery', method='psk-import')
        alice = session.send(User.Alice, 'resume_pending_psk', which=User.Bob, method=method)
        bob   = session.send(User.Bob, 'resume_pending_psk', which=User.Alice, method=method)
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        run_action(session, User.Alice, 'check_confirmation_retries_stopped')

        session.restart()
        self.check_delivery_type(method, pending=False)
        self.exchange_messages(f'reopening after missed {method} PSK deliveries')

    def test_restart_before_importing_a_file_psk_reopens_the_file_picker_and_keeps_messages_locked(self) -> None:
        """Retain file delivery, retry the picker, and reject oversized codes and wrong credentials."""
        self.export_psks_without_importing('file', check_oversized=True)
        self.session.restart()
        self.check_delivery_type('file', pending=True)
        self.import_psks_and_chat('file')

    def test_restart_before_importing_a_printed_psk_reopens_the_printed_form_and_keeps_messages_locked(self) -> None:
        """Retry printed import and reject oversized codes and wrong credentials before unlocking messaging."""
        self.export_psks_without_importing('paper', check_oversized=True)
        self.session.restart()
        self.check_delivery_type('paper', pending=True)
        self.import_psks_and_chat('paper')

    def test_replacing_a_pending_file_psk_with_a_printed_psk_changes_the_receiver_import_after_restart(self) -> None:
        """Replace both pending file exchanges, persist printed delivery, then import the new printouts."""
        self.export_psks_without_importing('file')
        session = self.session

        alice = session.send(User.Alice, 'replace_pending_psk', which=User.Bob, method='paper', value='pause')
        bob   = session.send(User.Bob, 'replace_pending_psk', which=User.Alice, method='paper', value='pause')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        self.check_delivery_type('paper', pending=True)
        session.restart()
        self.check_delivery_type('paper', pending=True)
        self.import_psks_and_chat('paper')

    def test_replacing_a_pending_printed_psk_with_hybrid_keys_removes_the_psk_import_requirement(self) -> None:
        """Complete a hybrid exchange instead, persist its type, and allow fresh messaging after restart."""
        self.export_psks_without_importing('paper')
        session = self.session

        alice = session.send(User.Alice, 'replace_pending_psk', which=User.Bob, method='hybrid')
        bob   = session.send(User.Bob, 'replace_pending_psk', which=User.Alice, method='hybrid')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        self.check_delivery_type('hybrid', pending=False)
        self.exchange_messages('hybrid replacement')
        session.restart()
        self.check_delivery_type('hybrid', pending=False)
        self.exchange_messages('hybrid replacement and restart')

    def test_replacing_a_pending_printed_psk_with_a_file_psk_opens_the_file_picker_after_restart(self) -> None:
        """Replace the printouts with new files and import only the newly chosen medium."""
        self.export_psks_without_importing('paper')
        session = self.session

        alice = session.send(User.Alice, 'replace_pending_psk', which=User.Bob, method='file', value='pause')
        bob   = session.send(User.Bob, 'replace_pending_psk', which=User.Alice, method='file', value='pause')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        self.check_delivery_type('file', pending=True)
        session.restart()
        self.check_delivery_type('file', pending=True)
        self.import_psks_and_chat('file')

    def test_replacing_a_pending_file_psk_with_hybrid_keys_removes_the_psk_import_requirement(self) -> None:
        """Replace unimported files with hybrid keys and retain unlocked messaging after restart."""
        self.export_psks_without_importing('file')
        session = self.session

        alice = session.send(User.Alice, 'replace_pending_psk', which=User.Bob, method='hybrid')
        bob   = session.send(User.Bob, 'replace_pending_psk', which=User.Alice, method='hybrid')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        self.check_delivery_type('hybrid', pending=False)
        self.exchange_messages('hybrid replacement')
        session.restart()
        self.check_delivery_type('hybrid', pending=False)
        self.exchange_messages('hybrid replacement and restart')

    def cancel_replacement_and_import_original_psks(self, method: str) -> None:
        """Cancel a replacement on each side and retain the original pending media across restart."""
        self.export_psks_without_importing(method)
        for side in (User.Alice, User.Bob):
            run_action(self.session, side, 'cancel_new_key_exchange')
        self.check_delivery_type(method, pending=True)
        self.session.restart()
        self.check_delivery_type(method, pending=True)
        self.import_psks_and_chat(method)

    def test_canceling_a_new_key_exchange_keeps_the_pending_file_psk_available_for_import(self) -> None:
        """Keep file import and the locked composer when the user cancels a replacement."""
        self.cancel_replacement_and_import_original_psks('file')

    def test_canceling_a_new_key_exchange_keeps_the_pending_printed_psk_available_for_import(self) -> None:
        """Keep printed import and the locked composer when the user cancels a replacement."""
        self.cancel_replacement_and_import_original_psks('paper')

    def exported_psk_file(self, side: User) -> Path:
        """Find the encrypted PSK file transferred to the named user's contact."""
        record = read_record(self.session.shared / f'{side}.psk.json')
        if record is None:
            self.fail(f'Missing exported PSK media from {side}')
        return Path(record['file'])

    def finish_file_psk_exchange(self, *, alice_import: str = '') -> None:
        """Complete the exchanges, reopen both apps, and send fresh messages with the saved keys."""
        session = self.session
        media   = [self.exported_psk_file(side) for side in session.sides]

        alice = session.send(User.Alice, 'resume_pending_psk', which=User.Bob, method='file', value=alice_import)
        bob   = session.send(User.Bob, 'resume_pending_psk', which=User.Alice, method='file')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        for file in media:
            self.assertFalse(file.exists(), 'Receiver must erase the media after saving the contact PSK')

        if alice_import == 'repeat-import':
            run_action(session, User.Alice, 'show_system_log')
            run_action(session, User.Alice, 'wait_for_receiver_system_message', text='Imported PSKs for Bob.')

        session.restart()
        self.check_delivery_type('file', pending=False)
        self.exchange_messages('reopening the app with imported PSK files')

    def test_receiver_keeps_the_contact_psk_file_when_it_cannot_save_the_keys(self) -> None:
        """Stall the real save, reject the failed import, then reopen and import the same files."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_PSK_IMPORT_INTERRUPTION': '1'}))
        self.session.restart()
        self.export_psks_without_importing('file')
        session     = self.session
        media       = self.exported_psk_file(User.Bob)
        key_db      = session.working_dirs[User.Alice] / DataDir.USER_DATA / f'{ProgramID.RX}_{DBName.KEY_STORE}'
        reached     = session.shared / 'alice.psk_import_write_reached.json'
        release     = session.shared / 'alice.psk_import_release_write.json'
        before_file = media.read_bytes()
        before_keys = key_db.read_bytes()

        action = session.send(User.Alice, 'resume_pending_psk', which=User.Bob, method='file', value='save-failure')
        try:
            deadline = time.monotonic() + PSK_WRITE_CHECKPOINT_TIMEOUT_SECONDS
            while not reached.exists() and time.monotonic() < deadline:
                session.check_workers()
                time.sleep(0.02)
            self.assertTrue(reached.exists(), 'Receiver did not reach the contact PSK write')
            self.assertEqual(media.read_bytes(), before_file)
            self.assertEqual(key_db.read_bytes(), before_keys)
            self.assertFalse((session.shared / 'alice.psk_import_returned.json').exists(),
                             'Receiver reported an import result before storage acknowledged it')
        finally:
            release.touch()
        session.wait_result(User.Alice, action)
        self.assertEqual(key_db.read_bytes(), before_keys)

        session.restart()
        self.check_delivery_type('file', pending=True)
        self.assertEqual(media.read_bytes(), before_file)
        self.finish_file_psk_exchange()

    def test_receiver_keeps_the_contact_psk_file_when_the_exchange_changes_during_import(self) -> None:
        """Reject an import for the replaced keyset, then finish a fresh exchange after reopening."""
        self.enterContext(patch.dict(os.environ, {'TFC_E2E_PSK_IMPORT_INTERRUPTION': '1'}))
        self.session.restart()
        self.export_psks_without_importing('file')
        session   = self.session
        old_media = self.exported_psk_file(User.Bob)
        before    = old_media.read_bytes()
        key_db    = session.working_dirs[User.Alice] / DataDir.USER_DATA / f'{ProgramID.RX}_{DBName.KEY_STORE}'
        old_keys  = key_db.read_bytes()

        run_action(session, User.Alice, 'resume_pending_psk', which=User.Bob, method='file', value='replaced-keys')
        self.assertNotEqual(key_db.read_bytes(), old_keys, 'Receiver did not persist the replacement keyset')
        session.restart()
        self.check_delivery_type('file', pending=True)
        self.assertEqual(old_media.read_bytes(), before)

        alice = session.send(User.Alice, 'replace_pending_psk', which=User.Bob, method='file', value='pause')
        bob   = session.send(User.Bob, 'replace_pending_psk', which=User.Alice, method='file', value='pause')
        session.wait_result(User.Alice, alice)
        session.wait_result(User.Bob, bob)
        self.finish_file_psk_exchange()
        self.assertEqual(old_media.read_bytes(), before)

    def test_receiver_rejects_oversized_psk_files_and_files_that_request_too_much_memory(self) -> None:
        """Reject both invalid files and allow the genuine PSK file to be imported afterward."""
        self.export_psks_without_importing('file')
        self.finish_file_psk_exchange(alice_import='invalid-file')

    def test_exporting_to_removable_media_keeps_existing_psk_files_and_symlinks(self) -> None:
        """Keep both kinds of occupied filenames intact and finish the exchange after clearing the destination."""
        self.export_psks_without_importing('file', check_collisions=True)
        self.finish_file_psk_exchange()

    def test_starting_receiver_psk_import_obeys_my_saved_password_rule(self) -> None:
        """Keep the exchange pending through rejection, then import and chat after reopening."""
        session = self.session
        for phase, enabled in (('protected', True), ('relaxed', False), ('restored', True)):
            with self.subTest(phase=phase):
                if phase != 'protected':
                    for side, peer in ((User.Alice, User.Bob), (User.Bob, User.Alice)):
                        run_action(session, side, 'select_navigation_contact', profile='main', which=peer)
                        run_action(session, side, 'remove_contact', method='gui')
                run_action(session, User.Alice, 'open_settings_dialog')
                run_action(session, User.Alice, 'edit_bool_setting', setting='auth_start_psk_import', enabled=enabled)
                run_action(session, User.Alice, 'save_settings_changes')
                self.export_psks_without_importing('file')
                session.restart()
                mode = 'protected-import' if enabled else 'unprotected-import'
                self.finish_file_psk_exchange(alice_import=mode)


if __name__ == '__main__':
    unittest.main()
