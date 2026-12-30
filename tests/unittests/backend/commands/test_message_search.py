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

from typing import cast

from src.backend.commands.message_search import MessageSearchCommand
from src.common.entities.group_id import GroupID
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import RxCommand
from tests.factories import create_contact, nick_to_profile_pub_key


class TestMessageSearchCommand(unittest.TestCase):
    """Protect the encrypted search command's exact wire fields and input validation."""

    def setUp(self) -> None:
        """Create independent profile-scoped contact and group conversation IDs."""
        self.contact_uid = WindowUID.for_contact(create_contact())
        self.group_uid   = WindowUID.for_profile_group(nick_to_profile_pub_key('Work'), GroupID(b'GRP1'))

    def test_encodes_complete_query_after_fixed_uid_and_one_byte_flag(self) -> None:
        """Keep empty and long Unicode queries byte-for-byte, including whitespace."""
        queries = ('', '  Straße <tag> & onion 🧅\n' + 'long query ' * 400 + '\t ')
        for uid in (self.contact_uid, self.group_uid):
            for query in queries:
                for include_history in (False, True):
                    with self.subTest(uid=uid, query_length=len(query), include_history=include_history):
                        command = MessageSearchCommand(uid, query, include_history)
                        encoded = command.to_serialized_command()
                        expected_flag = b'\x01' if include_history else b'\x00'
                        self.assertEqual(encoded.raw_bytes,
                                         b'LS' + uid.raw_bytes + expected_flag + query.encode())
                        self.assertEqual(MessageSearchCommand.from_serialized_command(encoded), command)

    def test_decodes_independent_payloads_and_preserves_query_text(self) -> None:
        """Read scope, history flag, and literal query from independently assembled bytes."""
        for uid in (self.contact_uid, self.group_uid):
            for flag in (b'\x00', b'\x01'):
                with self.subTest(uid=uid, flag=flag):
                    payload = uid.raw_bytes + flag + b'  Stra\xc3\x9fe\n\t '
                    decoded = MessageSearchCommand.from_serialized_command(SerializedCommand(RxCommand.LOG_SEARCH, payload))
                    self.assertEqual(decoded.window_uid, uid)
                    self.assertEqual(decoded.query, '  Straße\n\t ')
                    self.assertIs(decoded.include_history, flag == b'\x01')

    def test_rejects_untyped_conversation_ids(self) -> None:
        """Reject primitive substitutes instead of accepting an unscoped conversation."""
        for uid in (None, self.contact_uid.raw_bytes, str(self.contact_uid)):
            with self.subTest(uid=uid), self.assertRaisesRegex(ValidationError, 'invalid conversation ID'):
                MessageSearchCommand(cast(WindowUID, cast(object, uid)), 'needle', False)

    def test_rejects_wrong_uid_lengths(self) -> None:
        """Require the complete 32-byte scoped ID before encoding a search."""
        for length in (0, 1, 31, 33):
            with self.subTest(length=length), self.assertRaisesRegex(ValidationError, 'exactly 32 bytes'):
                MessageSearchCommand(WindowUID(b'x' * length), 'needle', False)

    def test_rejects_non_text_queries(self) -> None:
        """Reject query coercion that could change the user's requested search."""
        for query in (None, b'needle', 42):
            with self.subTest(query=query), self.assertRaisesRegex(ValidationError, 'invalid query fields'):
                MessageSearchCommand(self.contact_uid, cast(str, cast(object, query)), False)

    def test_rejects_non_boolean_history_flags(self) -> None:
        """Keep history authorization distinct from truthy or numeric values."""
        for flag in (None, 0, 1, 'true'):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValidationError, 'invalid query fields'):
                MessageSearchCommand(self.contact_uid, 'needle', cast(bool, cast(object, flag)))

    def test_invalid_query_unicode_preserves_the_encoding_failure(self) -> None:
        """Reject lone surrogates before they can reach the command queue."""
        with self.assertRaisesRegex(ValidationError, 'not valid UTF-8') as raised:
            MessageSearchCommand(self.contact_uid, '\ud800', True)
        self.assertIsInstance(raised.exception.__cause__, UnicodeEncodeError)

    def test_rejects_truncated_payloads(self) -> None:
        """Require the full conversation ID and history byte even for an empty query."""
        for length in (0, 1, 31, 32):
            with self.subTest(length=length), self.assertRaises(ValidationError):
                command = SerializedCommand(RxCommand.LOG_SEARCH, b'x' * length)
                MessageSearchCommand.from_serialized_command(command)

    def test_rejects_unknown_history_flag_bytes(self) -> None:
        """Reject every flag interpretation other than explicit session or history scope."""
        for flag in (b'\x02', b'\xff'):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValidationError, 'invalid history flag'):
                command = SerializedCommand(RxCommand.LOG_SEARCH, self.contact_uid.raw_bytes + flag + b'needle')
                MessageSearchCommand.from_serialized_command(command)

    def test_invalid_payload_utf8_preserves_the_decoding_failure(self) -> None:
        """Reject malformed, truncated, and surrogate UTF-8 without replacing characters."""
        for query in (b'\xff', b'\xc3', b'\xc0\xaf', b'\xed\xa0\x80'):
            with self.subTest(query=query):
                command = SerializedCommand(RxCommand.LOG_SEARCH, self.contact_uid.raw_bytes + b'\x01' + query)
                with self.assertRaisesRegex(ValidationError, 'not valid UTF-8') as raised:
                    MessageSearchCommand.from_serialized_command(command)
                self.assertIsInstance(raised.exception.__cause__, UnicodeDecodeError)


if __name__ == '__main__':
    unittest.main()
