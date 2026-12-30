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

from typing import Optional as O, TYPE_CHECKING

from src.common.crypto.keys.pending_key import (
    PENDING_HYBRID_RECORD_LENGTH,
    PENDING_LOCAL_RECORD_LENGTH,
    PENDING_PARTIAL_RECORD_LENGTH,
)
from src.common.entities.profile import PROFILE_RECORD_LENGTH, PROFILE_REPLICA_RECORD_LENGTH
from src.common.statics import CompoundFieldLength, CryptoVarLength, DBName, FieldLength, KeyLength, ProgramID, SettingLimitsInt, TFCSettingKey

if TYPE_CHECKING:
    from src.database.db_settings import Settings


DATABASE_ENCRYPTION_OVERHEAD = KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG


def encrypted_database_size_limit(database_name : str,
                                  program_id    : ProgramID,
                                  *,
                                  settings      : O['Settings'] = None,
                                  profile_count : O[int]        = None,
                                  ) -> O[int]:
    """Calculate native encrypted-file ceilings, including nonce and tag.

    Configured limits tighten ordinary loads. Before settings are authenticated,
    recovery uses the format's supported capacities. Generic database users with
    another format must supply their own read budget.
    """
    name = database_name.partition('_rekey')[0].removesuffix('_temp')

    profiles = SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX if profile_count is None else profile_count

    if name == DBName.SETTINGS:
        # Defer schema imports: their owners also import the database reader.
        from src.database.db_settings import Settings

        plaintext_size = len(Settings.HASH_RATCHET_LIMIT_MARKER)
        for key in Settings.storage_keys_for(program_id):
            if   key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT: plaintext_size += FieldLength.ENCODED_BYTE
            elif key in Settings.BOOL_SETTING_KEYS:            plaintext_size += FieldLength.ENCODED_BOOLEAN
            elif key in Settings.INT_SETTING_KEYS:             plaintext_size += FieldLength.ENCODED_INTEGER
            elif key in Settings.FLOAT_SETTING_KEYS:           plaintext_size += FieldLength.ENCODED_FLOAT
            elif key in Settings.STR_SETTING_KEYS:             plaintext_size += FieldLength.PADDED_UTF32_STR
            else: raise ValueError('Settings schema contains an unsupported field type.')

    elif name == DBName.EMOJI_FAVORITES:
        from src.database.db_emoji_favorites import EMOJI_PLAINTEXT_LENGTH

        plaintext_size = EMOJI_PLAINTEXT_LENGTH

    elif name == DBName.SCHEDULED_MESSAGES:
        from src.database.db_scheduled_messages import SCHEDULED_MESSAGES_MAX_BYTES

        plaintext_size = SCHEDULED_MESSAGES_MAX_BYTES

    elif name == DBName.BUFFER_KEY:
        plaintext_size = KeyLength.SYMMETRIC_KEY

    elif name == DBName.LOCAL_KEY:
        plaintext_size = 2 * KeyLength.SYMMETRIC_KEY + FieldLength.ENCODED_INTEGER + FieldLength.LKPK_HASH

    elif name == DBName.ONION_DB:
        max_profiles = (settings.max_number_of_profiles if settings is not None else SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX)

        if program_id == ProgramID.RX:
            from src.database.db_profiles import MAX_PROFILE_CAPACITY, PROFILE_REPLICA_ACTIVE_ID_LENGTH

            capacity       = max_profiles if settings is not None else MAX_PROFILE_CAPACITY
            plaintext_size = PROFILE_REPLICA_ACTIVE_ID_LENGTH + capacity * PROFILE_REPLICA_RECORD_LENGTH
        else:
            plaintext_size = max_profiles * PROFILE_RECORD_LENGTH

    elif name == DBName.GROUPS:
        max_groups     = (settings.max_number_of_groups        if settings is not None else SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MAX)
        max_members    = (settings.max_number_of_group_members if settings is not None else SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX)
        group_size     = (FieldLength.ONION_ADDRESS + CompoundFieldLength.GROUP_STATIC + max_members * FieldLength.ONION_ADDRESS)
        plaintext_size = FieldLength.GROUP_DB_HEADER + profiles * max_groups * group_size

    elif name in (DBName.CONTACTS, DBName.KEY_STORE, DBName.PENDING_KEYS) or name.startswith(f'{DBName.PENDING_KEYS}_'):

        max_contacts = (settings.max_number_of_contacts if settings is not None else SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX)

        if name == DBName.CONTACTS:
            plaintext_size = profiles * (max_contacts + 1) * CompoundFieldLength.PROFILE_CONTACT
        elif name == DBName.KEY_STORE:
            plaintext_size = profiles * max_contacts * CompoundFieldLength.PROFILE_KEYSET
        else:
            record_size: int = max(PENDING_HYBRID_RECORD_LENGTH, PENDING_PARTIAL_RECORD_LENGTH, PENDING_LOCAL_RECORD_LENGTH)

            plaintext_size = FieldLength.ENCODED_INTEGER + profiles * max_contacts * record_size
    else:
        return None

    return int(plaintext_size + DATABASE_ENCRYPTION_OVERHEAD)
