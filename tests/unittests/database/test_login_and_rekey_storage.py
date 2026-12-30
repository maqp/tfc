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

from contextlib import ExitStack
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from nacl.exceptions import CryptoError

from src.common.crypto.password import Password
from src.common.entities.group_id import GroupID
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.payload import MessagePayload
from src.common.entities.window_name import WindowName
from src.common.exceptions import InvalidPassword
from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import CompoundFieldLength, DBName, FieldLength, MessageHeader, Origin, ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolLogMessages, BoolQubes, BytesMessage, StrAccentColor
from src.database.database import TFCEncryptedDatabase, TFCUnencryptedDatabase
from src.database.db_contacts import ContactList
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import Message
from tests.end_to_end.common.argon2 import small_argon2_costs
from tests.factories import create_contact


class TestLoginAndRekeyStorage(unittest.TestCase):
    """Retain real derivation and encryption while isolating files and calibration."""

    def setUp(self) -> None:
        """Keep real databases in a temporary working directory with inexpensive Argon2."""
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(TemporaryDirectory())
        stack.enter_context(patch('src.database.database.get_working_dir', return_value=directory))
        stack.enter_context(patch('src.database.db_logs.get_working_dir', return_value=directory))
        stack.enter_context(patch('src.database.db_logs.ensure_dir'))
        stack.enter_context(small_argon2_costs())
        self.arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX,
                                            BoolLocalTest(True), BoolDataDiodeSockets(False), BoolQubes(False))
        self.master_key = self.open_login('original password')
        self.login_path = Path(TFCUnencryptedDatabase(DBName.LOGIN_DATA, ProgramID.TX).path_to_db)

    def open_login(self, password: str) -> MasterKey:
        """Open the real login database using the supplied password."""
        return MasterKey(self.arguments, password_provider=lambda _purpose: Password(password))

    def test_reopening_login_recovers_the_same_key_and_rejects_another_password(self) -> None:
        """Authenticate an on-disk login record without rewriting it on successful reload."""
        stored = self.login_path.read_bytes()
        restored = self.open_login('original password')
        self.assertEqual(restored.active_rekeying_key().raw_bytes, self.master_key.active_rekeying_key().raw_bytes)
        self.assertEqual(self.login_path.read_bytes(), stored)
        with self.assertRaises(InvalidPassword):
            self.open_login('incorrect password')
        self.assertEqual(self.login_path.read_bytes(), stored)

    def test_reopening_login_rejects_a_changed_checksum(self) -> None:
        """Reject a same-length corrupt record before password derivation."""
        stored = bytearray(self.login_path.read_bytes())
        stored[-1] ^= 1
        self.login_path.write_bytes(stored)
        with patch.object(MasterKey, 'timed_key_derivation') as derive:
            with self.assertRaises(SystemExit):
                self.open_login('original password')
        derive.assert_not_called()

    def test_live_authentication_rejects_replaced_login_verifier(self) -> None:
        """Keep created and reloaded sessions bound to their original passwords after valid verifier replacement."""
        sessions   = (self.master_key, self.open_login('original password'))
        ciphertext = self.master_key.encrypt_and_sign(b'original session data')
        self.login_path.unlink()
        replacement = self.open_login('attacker password')
        self.assertTrue(replacement.authenticate_password('attacker password'))
        for session in sessions:
            with self.subTest(reloaded=session is not self.master_key):
                self.assertTrue(session.authenticate_password('original password'))
                self.assertFalse(session.authenticate_password('attacker password'))
                self.assertTrue(session.authenticate_action())
                self.assertEqual(session.auth_and_decrypt(ciphertext), b'original session data')
                with patch.object(session, '_get_password', return_value=Password('attacker password')):
                    self.assertFalse(session.authenticate_action())

    def test_settings_reload_keeps_transmitter_and_receiver_values_separate(self) -> None:
        """Persist distinct settings in each program's encrypted file."""
        receiver_arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX,
                                                BoolLocalTest(True), BoolDataDiodeSockets(False), BoolQubes(False))
        scenarios = ((self.arguments, '#112233', False), (receiver_arguments, '#AABBCC', True))
        for arguments, color, logging in scenarios:
            settings = Settings(self.master_key, arguments)
            settings.accent_color = StrAccentColor(color)
            settings.log_messages_by_default = BoolLogMessages(logging)
            settings.store_settings()
            database = TFCEncryptedDatabase(DBName.SETTINGS, self.master_key, arguments.program_id)
            self.assertEqual(self.master_key.auth_and_decrypt(Path(database.path_to_db).read_bytes()),
                             settings.serialize())

        for arguments, color, logging in scenarios:
            with self.subTest(program=arguments.program_id):
                restored = Settings(self.master_key, arguments)
                self.assertEqual(restored.accent_color, color.lower())
                self.assertEqual(restored.log_messages_by_default, logging)

    def test_settings_reload_rejects_a_changed_authentication_tag(self) -> None:
        """Reject ciphertext corruption instead of returning default settings."""
        Settings(self.master_key, self.arguments)
        database = TFCEncryptedDatabase(DBName.SETTINGS, self.master_key, ProgramID.TX)
        path = Path(database.path_to_db)
        stored = bytearray(path.read_bytes())
        stored[-1] ^= 1
        path.write_bytes(stored)
        with self.assertRaises(SystemExit):
            Settings(self.master_key, self.arguments)

    def test_log_rekey_preserves_entries_and_activates_the_replacement_login(self) -> None:
        """Stage a new password, reencrypt the log, then reopen both with the replacement key."""
        settings = Settings(self.master_key, self.arguments)
        log = MessageLog(self.master_key, settings)
        entries = [byte * CompoundFieldLength.LOG_ENTRY for byte in (b'a', b'b', b'c')]
        for entry in entries:
            log.insert_log_entry(entry)
        original_login = self.login_path.read_bytes()
        original_log = Path(log.path_to_db).read_bytes()
        old_key = self.open_login('original password')

        self.master_key.create_replacement_key_from_password('replacement password')
        self.assertEqual(self.login_path.read_bytes(), original_login)
        self.assertTrue(self.master_key.authenticate_password('original password'))
        self.assertFalse(self.master_key.authenticate_password('replacement password'))
        Path(log.path_to_rekey_db).write_bytes(b'stale replacement')
        log.rekey_to_temp_db(self.master_key)
        self.assertEqual(Path(log.path_to_db).read_bytes(), original_log)
        self.assertEqual(list(log), entries)

        log.migrate_to_rekeyed_db()
        self.master_key.replace_database_data()
        self.assertTrue(self.master_key.authenticate_password('replacement password'))
        self.assertFalse(self.master_key.authenticate_password('original password'))
        restored_key = self.open_login('replacement password')
        self.assertTrue(restored_key.authenticate_password('replacement password'))
        self.assertFalse(restored_key.authenticate_password('original password'))
        restored_log = MessageLog(restored_key, settings)
        self.assertEqual(list(restored_log), entries)
        self.assertEqual(restored_key.active_rekeying_key().raw_bytes,
                         self.master_key.active_rekeying_key().raw_bytes)
        self.assertFalse(Path(log.path_to_rekey_db).exists())
        ciphertext = Path(log.path_to_db).read_bytes()
        self.assertEqual(len(ciphertext), len(original_log))
        for offset in range(0, len(ciphertext), log.ciphertext_length):
            with self.assertRaises(CryptoError):
                old_key.auth_and_decrypt(ciphertext[offset:offset + log.ciphertext_length])
        with self.assertRaises(InvalidPassword):
            self.open_login('original password')

    def test_encrypted_history_reconstructs_short_and_long_private_and_group_messages(self) -> None:
        """Recover UTF-8 text through real compression, packet assembly, and log encryption."""
        contact = create_contact()
        contacts = Mock(spec=ContactList)
        contacts.get_contact_by_pub_key.return_value = contact
        settings = Settings(self.master_key, self.arguments)
        timestamp = datetime(2026, 2, 3, 12, 30)
        group_id = GroupID(b'g' * FieldLength.GROUP_ID)
        # Distinct digests keep compression from reducing the long case to one packet.
        long_text = 'Hello 🌍 ' + ''.join(sha256(str(index).encode()).hexdigest() for index in range(64))
        for group in (False, True):
            for text in ('Hello 🌍', long_text):
                with self.subTest(group=group, long=text == long_text):
                    log = MessageLog(self.master_key, settings)
                    Path(log.path_to_db).write_bytes(b'')
                    header = (MessageHeader.GROUP_MESSAGE + bytes(FieldLength.ENCODED_INTEGER) + group_id.raw_bytes
                              + b'i' * FieldLength.GROUP_MSG_ID if group else
                              MessageHeader.PRIVATE_MESSAGE + bytes(FieldLength.ENCODED_INTEGER))
                    payload = MessagePayload.from_bytes(BytesMessage(bytes(9) + header + text.encode()))
                    self.assertEqual(len(payload) > 1, text == long_text)
                    for packet in payload:
                        log.write_log_entry(packet, contact.profile_pub_key, contact.onion_pub_key,
                                            log, Origin.CONTACT, timestamp)
                    selection = MessageLogSelection(contact.profile_pub_key,
                                                    None if group else contact.onion_pub_key,
                                                    group_id if group else None, WindowName('History'))

                    restored = MessageLog(self.master_key, settings)
                    messages, start = restored.collect_logs(contacts, selection)
                    self.assertEqual(start, timestamp)
                    self.assertEqual([message.msg_content for message in messages.values()], [text])
                    self.assertEqual(len(messages), 1)
                    message = next(iter(messages.values()))
                    assert isinstance(message, Message)
                    self.assertEqual(message.msg_origin, Origin.CONTACT)


if __name__ == '__main__':
    unittest.main()
