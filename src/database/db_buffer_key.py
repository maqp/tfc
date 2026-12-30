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

from typing import Optional as O, TYPE_CHECKING

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.statics import DBName, ProgramID
from src.database.database import TFCEncryptedDatabase

if TYPE_CHECKING:
    from src.database.db_masterkey import MasterKey


class RelayBufferKeyDB:
    """Keep Relay's session-independent storage key encrypted on Transmitter."""

    def __init__(self, master_key: 'MasterKey') -> None:
        """Load the existing key or durably store a newly generated key."""
        self.__database = TFCEncryptedDatabase(DBName.BUFFER_KEY, master_key, ProgramID.TX)
        if os.path.isfile(self.__database.path_to_db):
            self.buffer_key = BufferKey(self.__database.load_database())
        else:
            self.buffer_key = BufferKey()
            self.__database.store_database(self.buffer_key.raw_bytes)

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Stage the unchanged Buffer key under the replacement master key."""
        self.__database.rekey_to_temp_db(new_master_key, self.buffer_key.raw_bytes, migration_id=migration_id)
