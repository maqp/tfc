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

from src.backend.receiver.commands.security.authorize_file_import import authorize_file_import
from src.backend.receiver.payload_buffer import PayloadBuffer
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError
from src.common.statics import RxCommand


class TestAuthorizeFileImport(unittest.TestCase):
    """Test authorization delivered by encrypted file-import commands."""

    def test_command_authorizes_its_payload_token(self) -> None:
        """Use the command payload as the authorization token without its header."""
        token       = bytes(range(32))
        command     = SerializedCommand(RxCommand.CLASSIFY_FILE, token)
        payload_buf = PayloadBuffer()

        authorize_file_import(command, payload_buf)

        self.assertEqual(payload_buf.classify_import.token, token)

    def test_invalid_command_payload_preserves_existing_authorization(self) -> None:
        """Reject absent or incorrectly sized tokens without replacing a valid token."""
        token       = b't' * 32
        payload_buf = PayloadBuffer()
        payload_buf.classify_import.authorize(token)

        for invalid_token in (None, b'', b'x' * 31, b'x' * 33):
            with self.subTest(token=invalid_token):
                command = SerializedCommand(RxCommand.CLASSIFY_FILE, invalid_token)

                with self.assertRaisesRegex(SoftError, '^Invalid classify file token\\.$'):
                    authorize_file_import(command, payload_buf)

                self.assertEqual(payload_buf.classify_import.token, token)
