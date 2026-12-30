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

from unittest.mock import Mock, patch

from src.common.crypto.keys.pending_key import (
    PENDING_HYBRID_RECORD_LENGTH,
    PENDING_LOCAL_RECORD_LENGTH,
    PENDING_PARTIAL_RECORD_LENGTH,
)
from src.common.entities.profile import PROFILE_RECORD_LENGTH, PROFILE_REPLICA_RECORD_LENGTH
from src.common.statics import CompoundFieldLength, DBName, FieldLength, KeyLength, ProgramID, SettingLimitsInt
from src.database.db_emoji_favorites import EMOJI_PLAINTEXT_LENGTH
from src.database.db_profiles import MAX_PROFILE_CAPACITY, PROFILE_REPLICA_ACTIVE_ID_LENGTH
from src.database.db_scheduled_messages import SCHEDULED_MESSAGES_MAX_BYTES
from src.database.db_settings import Settings
from src.database.size_limits import DATABASE_ENCRYPTION_OVERHEAD, encrypted_database_size_limit


class TestEncryptedDatabaseSizeLimit(unittest.TestCase):
    """Verify native file ceilings for configured loads and startup recovery."""

    def test_fixed_formats_and_staged_names(self) -> None:
        """Apply the same size limit to original, temporary, and rekeying files."""
        sizes = ((DBName.BUFFER_KEY, KeyLength.SYMMETRIC_KEY),
                 (DBName.LOCAL_KEY, 2 * KeyLength.SYMMETRIC_KEY + FieldLength.ENCODED_INTEGER + FieldLength.LKPK_HASH),
                 (DBName.EMOJI_FAVORITES, EMOJI_PLAINTEXT_LENGTH),
                 (DBName.SCHEDULED_MESSAGES, SCHEDULED_MESSAGES_MAX_BYTES))
        for name, size in sizes:
            for suffix in ('', '_temp', '_rekey_' + 'a' * 32, '_rekey_' + 'a' * 32 + '_temp'):
                with self.subTest(name=name, suffix=suffix):
                    self.assertEqual(encrypted_database_size_limit(name + suffix, ProgramID.TX),
                                     size + DATABASE_ENCRYPTION_OVERHEAD)
        self.assertIsNone(encrypted_database_size_limit('custom_format', ProgramID.TX))

    def test_settings_schema_field_widths_and_unsupported_fields(self) -> None:
        """Count the Transmitter's stored fields and reject an unsupported schema entry."""
        stored   = set(Settings.storage_keys_for(ProgramID.TX))
        expected = (FieldLength.ENCODED_BYTE
                    + len(stored & Settings.BOOL_SETTING_KEYS) * FieldLength.ENCODED_BOOLEAN
                    + len(Settings.INT_SETTING_KEYS) * FieldLength.ENCODED_INTEGER
                    + len(Settings.FLOAT_SETTING_KEYS) * FieldLength.ENCODED_FLOAT
                    + len(Settings.STR_SETTING_KEYS) * FieldLength.PADDED_UTF32_STR)
        self.assertEqual(encrypted_database_size_limit(DBName.SETTINGS, ProgramID.TX),
                         expected + len(Settings.HASH_RATCHET_LIMIT_MARKER) + DATABASE_ENCRYPTION_OVERHEAD)
        with patch.object(Settings, 'STORAGE_SETTING_KEYS', ('unsupported',)):
            with self.assertRaisesRegex(ValueError, 'unsupported field type'):
                encrypted_database_size_limit(DBName.SETTINGS, ProgramID.TX)

    def test_profile_directory_formats_and_configured_capacity(self) -> None:
        """Distinguish Receiver replicas from Transmitter profile records."""
        settings = Mock(spec=Settings)
        settings.max_number_of_profiles = 3
        for program in (ProgramID.TX, ProgramID.RX):
            for configured in (False, True):
                with self.subTest(program=program, configured=configured):
                    if program == ProgramID.RX:
                        capacity = 3 if configured else MAX_PROFILE_CAPACITY
                        expected = PROFILE_REPLICA_ACTIVE_ID_LENGTH + capacity * PROFILE_REPLICA_RECORD_LENGTH
                    else:
                        capacity = 3 if configured else SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX
                        expected = capacity * PROFILE_RECORD_LENGTH
                    self.assertEqual(encrypted_database_size_limit(DBName.ONION_DB, program,
                                                                   settings=settings if configured else None),
                                     expected + DATABASE_ENCRYPTION_OVERHEAD)

    def test_partitioned_formats_use_profile_and_contact_capacities(self) -> None:
        """Bound every partition, including the extra local contact and pending header."""
        settings = Mock(spec=Settings)
        settings.max_number_of_contacts      = 7
        settings.max_number_of_groups        = 5
        settings.max_number_of_group_members = 4

        pending_lengths: tuple[int, ...] = (PENDING_HYBRID_RECORD_LENGTH, PENDING_PARTIAL_RECORD_LENGTH,
                                            PENDING_LOCAL_RECORD_LENGTH)
        pending_size = max(pending_lengths)
        for configured in (False, True):
            contacts = 7 if configured else SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX
            groups   = 5 if configured else SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MAX
            members  = 4 if configured else SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX
            for profile_count in (None, 0, 2):
                profiles = SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX if profile_count is None else profile_count
                sizes = ((DBName.CONTACTS, profiles * (contacts + 1) * CompoundFieldLength.PROFILE_CONTACT),
                         (DBName.KEY_STORE, profiles * contacts * CompoundFieldLength.PROFILE_KEYSET),
                         (DBName.PENDING_KEYS, FieldLength.ENCODED_INTEGER + profiles * contacts * pending_size),
                         (f'{DBName.PENDING_KEYS}_partition', FieldLength.ENCODED_INTEGER + profiles * contacts * pending_size),
                         (DBName.GROUPS, FieldLength.GROUP_DB_HEADER + profiles * groups *
                          (FieldLength.ONION_ADDRESS + CompoundFieldLength.GROUP_STATIC + members * FieldLength.ONION_ADDRESS)))
                for name, size in sizes:
                    with self.subTest(configured=configured, profiles=profiles, name=name):
                        self.assertEqual(encrypted_database_size_limit(name, ProgramID.RX,
                                                                       settings=settings if configured else None,
                                                                       profile_count=profile_count),
                                         size + DATABASE_ENCRYPTION_OVERHEAD)
