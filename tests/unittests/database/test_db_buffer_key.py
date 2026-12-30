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


import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from src.common.crypto.keys.keys_symmetric import SymmetricKey
from src.common.types_custom import BoolRekeyDB
from src.database.db_buffer_key import RelayBufferKeyDB
from src.database.db_masterkey import MasterKey


class TestRelayBufferKeyDB(unittest.TestCase):
    """Verify durable Relay keys survive restarts and master-key replacement."""

    def test_create_reload_and_rekey_preserve_the_buffer_key(self) -> None:
        """Persist a new key and re-encrypt the same bytes under a replacement key."""
        master_key = MasterKey.__new__(MasterKey)
        master_key.replace_active_key(b'k' * 32)
        replacement = MasterKey.__new__(MasterKey)
        replacement.replace_active_key(b'r' * 32)
        with tempfile.TemporaryDirectory() as directory, \
             patch('src.database.database.get_working_dir', return_value=directory), \
             patch.object(replacement, '_get_key', return_value=SymmetricKey(b'n' * 32)):
            database = RelayBufferKeyDB(master_key)
            restored = RelayBufferKeyDB(master_key)
            self.assertEqual(restored.buffer_key.raw_bytes, database.buffer_key.raw_bytes)
            database.rekey_to_temp_db(replacement, migration_id='test-migration')
            staged_path = Path(directory) / 'user_data' / 'tx_buffer_key_rekey_test-migration'
            self.assertEqual(replacement.auth_and_decrypt(staged_path.read_bytes(), rekey=BoolRekeyDB(True)),
                             database.buffer_key.raw_bytes)
            self.assertEqual(RelayBufferKeyDB(master_key).buffer_key.raw_bytes, database.buffer_key.raw_bytes)
