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

import dataclasses
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast, Optional as O
from unittest.mock import Mock, patch

from src.common.exceptions import CriticalError, SoftError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import FileReceptionMode, DBName, FieldLength, HashRatchet, ProgramID, ProgramName, SettingLimitsInt, TFCSettingKey
from src.common.types_custom import (
    BoolDataDiodeSockets,
    BoolLocalTest,
    BoolLogMessages,
    BoolQubes,
    BoolReplaceDB,
    BoolRequireActionAuthentication,
    BoolRequireResends,
    FloatTMRandomDelay,
    FloatTMStaticDelay,
    IntAutoreplayTimes,
    IntMaxNumberOfContacts,
    IntMaxNumberOfGroupMembers,
    IntMaxNumberOfGroups,
    IntMessageTextContrast,
    StrAccentColor,
)
from src.common.utils.encoding import double_to_bytes, int_to_bytes
from src.database.database import TFCEncryptedDatabase
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_masterkey import MasterKey
from src.database.db_settings import Settings
from src.database.rekeying import DatabaseRekeying


class MemoryDatabase(TFCEncryptedDatabase):
    """Persistent plaintext stand-in for the encrypted settings database."""

    def __init__(self, path: Path, plaintext: O[bytes] = None) -> None:
        """Create an in-memory database backed by a path marker."""
        self._path_to_db : str                               = str(path)
        self.plaintext   : O[bytes]                          = plaintext
        self.store_calls : list[tuple[bytes, BoolReplaceDB]] = []
        self.rekeyed     : O[tuple[MasterKey, bytes]]        = None
        self.migrated    : bool                              = False
        super().__init__('settings', object.__new__(MasterKey), ProgramID.TX)
        if plaintext is not None:
            path.touch()

    @property
    def database_dir(self) -> str:
        """Return the test-specific database directory."""
        return str(Path(self._path_to_db).parent)

    @property
    def path_to_db(self) -> str:
        """Return the test-specific database path."""
        return self._path_to_db

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Retain plaintext and record its replacement policy."""
        self.plaintext = data_to_write
        self.store_calls.append((data_to_write, replace))
        Path(self.path_to_db).touch()

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Return the previously retained plaintext."""
        if self.plaintext is None:
            raise RuntimeError('The test database had no stored plaintext.')
        if max_bytes is not None and len(self.plaintext) > max_bytes:
            raise AssertionError('Test database exceeded its byte limit.')
        return self.plaintext

    def rekey_to_temp_db(self,
                         new_master_key : MasterKey,
                         data_to_write  : bytes,
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Record creation of a temporary rekeyed database."""
        self.rekeyed = new_master_key, data_to_write

    def migrate_to_rekeyed_db(self) -> None:
        """Record activation of the temporary rekeyed database."""
        self.migrated = True


class CapacityContacts:
    """Expose the largest contact partition used by capacity validation."""

    def __init__(self, size: int) -> None:
        self.size = size

    def size_of_largest_profile(self) -> int:
        """Return the configured largest contact partition."""
        return self.size


class CapacityGroups:
    """Expose group sizes used by capacity validation."""

    def __init__(self, size: int) -> None:
        self.size = size

    def size_of_largest_group(self) -> int:
        """Return the configured largest group membership."""
        return self.size

    def size_of_largest_profile(self) -> int:
        """Return the configured largest group partition."""
        return self.size


class TestSettings(unittest.TestCase):
    """Test schema dispatch, persistence, and validation."""

    def test_contact_capacity_update_forwards_migration_and_completion(self) -> None:
        """Forward coordinated capacity writes to the settings database."""
        settings, _database = self.build()
        migration           = object.__new__(DatabaseRekeying)
        with patch('src.database.database.TFCEncryptedDatabase.begin_contact_capacity_update') as begin, \
             patch('src.database.database.TFCEncryptedDatabase.end_contact_capacity_update') as end:
            settings.begin_contact_capacity_update(migration)
            begin.assert_called_once_with(migration)
            end.assert_not_called()
            settings.end_contact_capacity_update()
            end.assert_called_once_with()

    def test_change_setting_can_defer_persistence(self) -> None:
        """Keep a changed value in memory until a coordinated write is requested."""
        settings, database = self.build()
        previous_plaintext = database.plaintext
        previous_writes    = len(database.store_calls)
        contacts           = cast(ContactList, cast(object, CapacityContacts(0)))
        groups             = cast(GroupList, cast(object, CapacityGroups(0)))

        settings.change_setting(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, 'true', contacts, groups, store=False)

        self.assertTrue(settings.log_messages_by_default)
        self.assertEqual(database.plaintext, previous_plaintext)
        self.assertEqual(len(database.store_calls), previous_writes)
        settings.store_settings()
        self.assertEqual(len(database.store_calls), previous_writes + 1)
        self.assertNotEqual(database.plaintext, previous_plaintext)

    def setUp(self) -> None:
        """Create isolated plaintext storage and launch arguments."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.arguments = LaunchArgumentsTCB(program_name       = ProgramName.TRANSMITTER,
                                            program_id         = ProgramID.TX,
                                            local_test         = BoolLocalTest(False),
                                            data_diode_sockets = BoolDataDiodeSockets(False),
                                            qubes              = BoolQubes(False))

    def build(self, plaintext: O[bytes] = None) -> tuple[Settings, MemoryDatabase]:
        """Construct Settings with a persistent encrypted-database double."""
        database = MemoryDatabase(Path(self.directory.name) / f'{self.arguments.program_id}-settings', plaintext)
        with patch('src.database.db_settings.TFCEncryptedDatabase', return_value=database):
            settings = Settings(object.__new__(MasterKey), self.arguments)
        return settings, database

    @staticmethod
    def replace_serialized_field(settings    : Settings,
                                 key         : TFCSettingKey,
                                 replacement : bytes,
                                 ) -> bytes:
        """Replace one fixed-width serialized field without shifting offsets."""
        keys         = settings.storage_key_list
        index        = keys.index(key)
        prefix       = settings._serialize_setting_keys(keys[:index])
        encoded      = settings._serialize_setting_keys((key,))
        serialized   = settings.serialize()
        field_offset = len(prefix)
        if len(replacement) != len(encoded):
            raise AssertionError('Replacement field had an invalid length.')
        return serialized[:field_offset] + replacement + serialized[field_offset + len(encoded):]

    @staticmethod
    def setting_value(key: TFCSettingKey) -> bool | int | float | str:
        """Provide one valid non-default value for each settings type."""
        strings = {
            TFCSettingKey.ACCENT_COLOR                      : '#AABBCC',
            TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN : 'nowhere',
            TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN         : 'contact_list',
            TFCSettingKey.SHOW_GROUP_ID_IN                  : 'conversation_window',
            TFCSettingKey.DOUBLE_SPACE_ACTION               : 'lock',
        }
        integers = {
            TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS : 400,
            TFCSettingKey.MAX_NUMBER_OF_GROUPS        : 400,
            TFCSettingKey.MAX_NUMBER_OF_CONTACTS      : 400,
            TFCSettingKey.MAX_NUMBER_OF_PROFILES      : 400,
            TFCSettingKey.MESSAGE_TEXT_CONTRAST       : 88,
            TFCSettingKey.AUTOREPLAY_TIMES            : 2,
            TFCSettingKey.HASH_RATCHET_MAX_LIMIT      : 5000,
            TFCSettingKey.MAX_DECOMPRESS_SIZE_MB      : 101,
            TFCSettingKey.PSK_TIME_COST               : 3,
            TFCSettingKey.PSK_MEMORY_COST             : 2**32 - 1,
            TFCSettingKey.PSK_PARALLELISM             : 4,
            TFCSettingKey.OSK_SHADE_OSK               : 200,
            TFCSettingKey.OSK_SHADE_KEYS              : 180,
            TFCSettingKey.OSK_SHADE_CURSOR            : 160,
            TFCSettingKey.OSK_CONTRAST_KEYS           : 90,
            TFCSettingKey.OSK_CONTRAST_CURSOR         : 80,
            TFCSettingKey.OSK_FONT_SIZE               : 20,
        }
        floats = {
            TFCSettingKey.TM_STATIC_DELAY             : 2.5,
            TFCSettingKey.TM_RANDOM_DELAY             : 2.5,
            TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION : 1.5,
        }
        if key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
            return FileReceptionMode.ACCEPT_MANUALLY
        if key in strings:
            return strings[key]
        if key in integers:
            return integers[key]
        if key in floats:
            return floats[key]
        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Schema and Persistence                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_defaults_are_stored_with_the_complete_current_schema(self) -> None:
        """Persist all declared settings once and expose the runtime metadata."""
        settings, database = self.build()

        self.assertEqual(settings.db_prefix, ProgramID.TX)
        self.assertEqual(settings.key_list,         list(Settings.SETTING_KEYS))
        self.assertEqual(settings.modal_key_list,   list(Settings.MODAL_SETTING_KEYS))
        self.assertEqual(settings.storage_key_list, list(Settings.STORAGE_SETTING_KEYS))
        self.assertEqual(set(settings.defaults), set(Settings.SETTING_KEYS))
        self.assertTrue(settings.auth_declassify)
        self.assertTrue(settings.auth_passthrough)
        self.assertEqual(settings.hash_ratchet_max_limit, HashRatchet.MAX_CATCHUP_OFFSET)
        self.assertEqual(len(database.store_calls), 1)
        self.assertEqual(database.plaintext, settings.serialize())

    def test_each_declared_key_dispatches_to_its_typed_storage_and_round_trips(self) -> None:
        """Exercise every getter, converter, and setter branch through public dispatch."""
        settings, database = self.build()
        expected: dict[TFCSettingKey, bool | int | float | str] = {}
        for key_value in settings.key_list:
            key   = TFCSettingKey(key_value)
            value = self.setting_value(key)
            with self.subTest(key=key):
                settings.set_setting_value(key, value)
                expected[key] = str(value).lower() if key == TFCSettingKey.ACCENT_COLOR else value
                self.assertEqual(settings.get_setting_value(key), expected[key])
                self.assertEqual(settings.get_setting_value(str(key)), expected[key])

        settings.store_settings()
        restored, restored_database = self.build(database.load_database())
        expected[TFCSettingKey.REQUIRE_RESENDS] = False  # Runtime value comes from the gateway JSON.
        self.assertEqual({key: restored.get_setting_value(key) for key in expected}, expected)
        self.assertEqual(len(restored_database.store_calls), 0)

    def test_previous_endpoint_settings_are_rejected_without_rewriting(self) -> None:
        """Reject Receiver and Transmitter records missing the hash ratchet limit."""
        for program, name in ((ProgramID.TX, ProgramName.TRANSMITTER), (ProgramID.RX, ProgramName.RECEIVER)):
            with self.subTest(program=program):
                self.arguments = dataclasses.replace(self.arguments, program_id=program, program_name=name)
                current, _     = self.build()
                legacy         = current._serialize_setting_keys(current.storage_key_list[:-1])
                database       = MemoryDatabase(Path(self.directory.name) / f'{program}-legacy-settings', legacy)

                with patch('src.database.db_settings.TFCEncryptedDatabase', return_value=database), \
                        patch('src.common.exceptions.graceful_exit'):
                    with self.assertRaisesRegex(CriticalError, 'Invalid settings database length'):
                        Settings(object.__new__(MasterKey), self.arguments)
                self.assertEqual(database.plaintext, legacy)
                self.assertEqual(database.store_calls, [])

    def test_settings_with_invalid_hash_ratchet_marker_are_rejected(self) -> None:
        """Fail closed on a malformed settings schema marker."""
        current, _ = self.build()
        corrupt    = current.serialize().replace(Settings.HASH_RATCHET_LIMIT_MARKER,
                                                bytes(len(Settings.HASH_RATCHET_LIMIT_MARKER)))
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'Invalid hash ratchet limit in settings database'):
                self.build(corrupt)

    def test_incomplete_settings_are_rejected_without_rewriting_storage(self) -> None:
        """Reject a settings record missing its lock timeout without rewriting it."""
        current, _ = self.build()
        current.set_setting_value(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, BoolLogMessages(True))
        current.set_setting_value(TFCSettingKey.MESSAGE_TEXT_CONTRAST, IntMessageTextContrast(88))
        current.set_setting_value(TFCSettingKey.TM_STATIC_DELAY, FloatTMStaticDelay(2.5))
        current.set_setting_value(TFCSettingKey.ACCENT_COLOR, StrAccentColor('#aabbcc'))
        current.set_setting_value(TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW, BoolRequireActionAuthentication(False))
        keys       = current.storage_key_list
        lock_index = keys.index(TFCSettingKey.AUTO_LOCK_TIMEOUT)

        incomplete = current._serialize_setting_keys(keys[:lock_index] + keys[lock_index + 1:])
        database   = MemoryDatabase(Path(self.directory.name) / 'incomplete-settings', incomplete)

        with patch('src.database.db_settings.TFCEncryptedDatabase', return_value=database), \
                patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'Invalid settings database length'):
                Settings(object.__new__(MasterKey), self.arguments)
        self.assertEqual(database.load_database(), incomplete)
        self.assertEqual(database.store_calls, [])

    def test_legacy_transmitter_settings_are_rejected_without_rewriting(self) -> None:
        """Require the current layout even if the record uses a formerly supported layout."""
        current, _ = self.build()
        pre_psk    = current._serialize_setting_keys(current.storage_key_list[:-(len(Settings.PSK_SETTING_KEYS) + 1)])

        for legacy in (pre_psk, pre_psk[:-FieldLength.ENCODED_BOOLEAN]):
            with self.subTest(length=len(legacy)):
                database = MemoryDatabase(Path(self.directory.name) / 'legacy-settings', legacy)
                with patch('src.database.db_settings.TFCEncryptedDatabase', return_value=database), \
                        patch('src.common.exceptions.graceful_exit'):
                    with self.assertRaisesRegex(CriticalError, 'Invalid settings database length'):
                        Settings(object.__new__(MasterKey), self.arguments)
                self.assertEqual(database.load_database(), legacy)
                self.assertEqual(database.store_calls, [])

    def test_unrepresentable_psk_memory_cost_is_rejected(self) -> None:
        """Reject values that would encode a different memory cost in a PSK export."""
        key         = TFCSettingKey.PSK_MEMORY_COST
        settings, _ = self.build()
        invalid     = settings.to_int_setting_value(key, 1536 * 1024 + 1)
        with self.assertRaisesRegex(SoftError, 'supported preset'):
            settings.validate_int_setting_limit(key, invalid)

        plaintext          = self.replace_serialized_field(settings, key, int_to_bytes(invalid))
        restored, database = self.build(plaintext)
        self.assertEqual(restored.psk_memory_cost, settings.psk_memory_cost)
        self.assertEqual(database.store_calls, [(settings.serialize(), BoolReplaceDB(True))])

    def test_preview_policy_round_trips_without_rewriting_storage(self) -> None:
        """Retain both persisted policy choices when the settings record is complete."""
        settings, database = self.build()
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                settings.set_setting_value(TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW,
                                           BoolRequireActionAuthentication(enabled))
                settings.store_settings()
                restored, restored_database = self.build(database.load_database())
                self.assertEqual(restored.auth_contact_message_preview, enabled)
                self.assertEqual(restored.serialize(), settings.serialize())
                self.assertEqual(restored_database.store_calls, [])

    def test_receiver_omits_resend_blocking_from_storage_and_settings(self) -> None:
        """Keep Receiver resend blocking at its default without a persisted field."""
        self.arguments = dataclasses.replace(self.arguments, program_id=ProgramID.RX, program_name=ProgramName.RECEIVER)

        settings, _              = self.build()
        plaintext                = settings.serialize()
        settings.require_resends = BoolRequireResends(True)
        self.assertEqual(settings.serialize(), plaintext)

        restored, database = self.build(plaintext)

        self.assertFalse(restored.require_resends)
        for key in (TFCSettingKey.AUTH_DECLASSIFY, TFCSettingKey.AUTH_PASSTHROUGH, TFCSettingKey.REQUIRE_RESENDS,
                    *Settings.PSK_SETTING_KEYS):
            self.assertNotIn(key, restored.key_list)
            self.assertNotIn(key, restored.modal_key_list)
            self.assertNotIn(key, restored.storage_key_list)
        self.assertEqual(database.store_calls, [])
        self.assertEqual(database.plaintext, plaintext)

        reloaded, reloaded_database = self.build(database.load_database())
        self.assertFalse(reloaded.require_resends)
        self.assertEqual(reloaded_database.store_calls, [])

    def test_receiver_rejects_resend_policy_changes_without_writing_settings(self) -> None:
        """Keep resend blocking disabled when a Receiver user tries to enable it."""
        self.arguments = dataclasses.replace(self.arguments, program_id=ProgramID.RX, program_name=ProgramName.RECEIVER)

        settings, database = self.build()
        previous_writes    = len(database.store_calls)
        previous_plaintext = database.plaintext
        contacts           = cast(ContactList, cast(object, CapacityContacts(0)))
        groups             = cast(GroupList, cast(object, CapacityGroups(0)))

        with self.assertRaisesRegex(SoftError, "'require_resends' cannot be changed on Receiver"):
            settings.change_setting(TFCSettingKey.REQUIRE_RESENDS, 'true', contacts, groups)

        self.assertFalse(settings.require_resends)
        self.assertEqual(len(database.store_calls), previous_writes)
        self.assertEqual(database.plaintext, previous_plaintext)

    def test_rekey_operations_delegate_the_current_serialized_record(self) -> None:
        """Pass the exact current plaintext to the encrypted database boundary."""
        settings, database = self.build()
        replacement_key    = object.__new__(MasterKey)

        settings.rekey_to_temp_db(replacement_key)
        settings.migrate_to_rekeyed_db()

        self.assertEqual(database.rekeyed, (replacement_key, settings.serialize()))
        self.assertTrue(database.migrated)

    def test_store_forwards_replacement_policy(self) -> None:
        """Pass an explicit replacement policy to encrypted storage."""
        settings, database = self.build()
        settings.store_settings(BoolReplaceDB(False))

        self.assertEqual(database.store_calls[-1],
                         (settings.serialize(), BoolReplaceDB(False)))

    def test_database_factory_receives_master_key_and_program(self) -> None:
        """Create the encrypted settings database in the selected program scope."""
        database   = MemoryDatabase(Path(self.directory.name) / 'factory')
        master_key = object.__new__(MasterKey)
        with patch('src.database.db_settings.TFCEncryptedDatabase',
                   return_value=database) as factory:
            Settings(master_key, self.arguments)

        factory.assert_called_once_with(DBName.SETTINGS, master_key, ProgramID.TX)
        self.assertEqual(len(database.store_calls), 1)

    def test_default_file_reception_round_trips_one_byte_and_rejects_invalid_modes(self) -> None:
        """Read and write the default file policy for Receiver without coercing other values."""
        settings, _database = self.build()
        key      = TFCSettingKey.ACCEPT_FILES_BY_DEFAULT
        contacts = cast(ContactList, cast(object, CapacityContacts(0)))
        groups   = cast(GroupList, cast(object, CapacityGroups(0)))

        for mode in FileReceptionMode:
            with self.subTest(mode=mode):
                settings.change_setting(key, str(mode.value), contacts, groups)
                self.assertEqual(settings._serialize_setting_keys((key,)), bytes([mode.value]))
                restored, _ = self.build(settings.serialize())
                self.assertIs(restored.get_setting_value(key), mode)

        with self.assertRaisesRegex(TypeError, 'Expected a file reception mode'):
            settings.set_setting_value(key, True)
        with self.assertRaisesRegex(SoftError, 'Invalid file reception mode'):
            settings.change_setting(key, '3', contacts, groups)
        plaintext = self.replace_serialized_field(settings, key, b'\x03')
        with (patch('src.common.exceptions.graceful_exit'),
              self.assertRaisesRegex(CriticalError, 'Invalid default file reception mode')):
            self.build(plaintext)

    def test_invalid_persisted_values_reset_to_defaults_and_rewrite(self) -> None:
        """Repair invalid integer, float, and text fields from authenticated storage."""
        current, _database = self.build()
        accent_length      = len(current._serialize_setting_keys((TFCSettingKey.ACCENT_COLOR,)))

        cases = ((TFCSettingKey.MAX_NUMBER_OF_CONTACTS, int_to_bytes(301),             current.defaults[TFCSettingKey.MAX_NUMBER_OF_CONTACTS]),
                 (TFCSettingKey.TM_STATIC_DELAY,        double_to_bytes(float('inf')), current.defaults[TFCSettingKey.TM_STATIC_DELAY]),
                 (TFCSettingKey.ACCENT_COLOR,           b'\xff' * accent_length,       current.defaults[TFCSettingKey.ACCENT_COLOR]))
        for key, replacement, default in cases:
            with self.subTest(key=key):
                plaintext          = self.replace_serialized_field(current, key, replacement)
                restored, database = self.build(plaintext)
                self.assertEqual(restored.get_setting_value(key), default)
                self.assertEqual(database.plaintext, restored.serialize())
                self.assertEqual(len(database.store_calls), 1)

    def test_rejected_persisted_boolean_resets_to_default_and_rewrites(self) -> None:
        """Repair a persisted boolean when its validator rejects the decoded value."""
        current, _database = self.build()
        current.log_messages_by_default = BoolLogMessages(True)
        plaintext          = current.serialize()
        original_validator = Settings.validate_bool_setting_value
        validation_calls   = 0

        def reject_first_boolean(value: Any) -> None:
            """Reject the first boolean and validate all remaining fields normally."""
            nonlocal validation_calls
            validation_calls += 1
            if validation_calls == 1:
                raise SoftError('Rejected persisted boolean.')
            original_validator(value)

        with patch.object(Settings, 'validate_bool_setting_value', side_effect=reject_first_boolean):
            restored, database = self.build(plaintext)

        self.assertFalse(restored.log_messages_by_default)
        self.assertEqual(database.plaintext, restored.serialize())
        self.assertEqual(len(database.store_calls), 1)

    def test_boolean_validation_rejects_values_outside_configured_limits(self) -> None:
        """Reject a decoded boolean when configured limit metadata excludes its value."""
        limits = (Mock(value=2), Mock(value=3))
        with patch.object(Settings, 'get_bool_setting_limits', return_value=limits):
            with self.assertRaisesRegex(SoftError, 'Invalid boolean setting value'):
                Settings.validate_bool_setting_value(BoolLogMessages(True))

    def test_invalid_serialized_attribute_type_raises_critical_error(self) -> None:
        """Reject an impossible in-memory value before database persistence."""
        settings, _database      = self.build()
        settings.tm_random_delay = cast(FloatTMRandomDelay, cast(object, b'invalid'))
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'Invalid attribute type'):
                settings.store_settings()

    def test_unrecognized_database_length_raises_critical_error(self) -> None:
        """Reject plaintext lengths outside the current settings schema."""
        current, _ = self.build()
        with patch('src.common.exceptions.graceful_exit'):
            for plaintext in (current.serialize()[:-2], bytes(len(current.serialize()) + 1)):
                with self.subTest(length=len(plaintext)):
                    with self.assertRaisesRegex(CriticalError, 'Invalid settings database length'):
                        self.build(plaintext)

    def test_loading_rejects_untyped_fields_and_trailing_data(self) -> None:
        """Reject untyped fields and trailing plaintext."""
        current, database = self.build()
        plaintext         = cast(bytes, database.plaintext)
        with patch('src.common.exceptions.graceful_exit'):
            bool_keys = Settings.BOOL_SETTING_KEYS - {TFCSettingKey.LOG_MESSAGES_BY_DEFAULT}
            with patch.object(Settings, 'BOOL_SETTING_KEYS', bool_keys):
                with self.assertRaisesRegex(CriticalError, 'Invalid data type'):
                    self.build(plaintext)

            trailing_plaintext = plaintext + b'\x00'
            with patch.object(Settings, '_serialize_settings', return_value=trailing_plaintext):
                with self.assertRaisesRegex(CriticalError, 'Invalid trailing data'):
                    self.build(trailing_plaintext)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           User-Facing Validation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_change_setting_parses_and_persists_each_setting_category(self) -> None:
        """Parse textual UI values, apply them, and persist one updated record."""
        settings, database = self.build()
        contacts = cast(ContactList, cast(object, CapacityContacts(0)))
        groups   = cast(GroupList, cast(object, CapacityGroups(0)))

        cases = (
            (TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, 'true',      True),
            (TFCSettingKey.MAX_NUMBER_OF_CONTACTS,  '400',       400),
            (TFCSettingKey.TM_STATIC_DELAY,         '2.5',       2.5),
            (TFCSettingKey.ACCENT_COLOR,            ' #AaBbCc ', '#aabbcc'),
        )

        for key, text, expected in cases:
            with self.subTest(key=key):
                before = len(database.store_calls)
                settings.change_setting(key, text, contacts, groups)
                self.assertEqual(settings.get_setting_value(key), expected)
                self.assertEqual(len(database.store_calls), before + 1)

    def test_parsers_and_domain_validation_reject_invalid_values(self) -> None:
        """Report invalid command input and bounds with the expected SoftError."""
        settings, _ = self.build()
        for parser, text in ((settings.parse_bool_value,  'yes'),
                             (settings.parse_int_value,   'one'),
                             (settings.parse_float_value, 'one'),
                             (settings.parse_float_value, 'nan'),
                             (settings.parse_float_value, 'infinity')):
            with self.subTest(parser=parser.__name__, text=text):
                with self.assertRaisesRegex(SoftError, "Invalid setting value"):
                    parser(text)

        for key, value in ((TFCSettingKey.ACCENT_COLOR,                      '#abcdzz'),
                           (TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN, 'both'),
                           (TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN,         'profile_list'),
                           (TFCSettingKey.SHOW_GROUP_ID_IN,                  'profile_list'),
                           (TFCSettingKey.DOUBLE_SPACE_ACTION,               'reboot')):
            with self.subTest(key=key):
                with self.assertRaises(SoftError):
                    settings.set_str_setting_value(key, settings.to_str_setting_value(key, value))

        with self.assertRaisesRegex(SoftError, r'positive multiples of 100\.'):
            settings.validate_database_limit(TFCSettingKey.MAX_NUMBER_OF_CONTACTS, IntMaxNumberOfContacts(310))
        with self.assertRaisesRegex(SoftError, 'between'):
            settings.validate_int_setting_limit(TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(-1))
        with self.assertRaisesRegex(SoftError, 'Invalid value'):
            settings.validate_float_setting_value(TFCSettingKey.TM_STATIC_DELAY, float('inf'))
        with self.assertRaisesRegex(SoftError, 'between'):
            settings.validate_float_setting_value(TFCSettingKey.TM_STATIC_DELAY, FloatTMStaticDelay(0.0))

    def test_capacity_validation_protects_existing_contacts_and_groups(self) -> None:
        """Prevent reducing database capacities below current profile data."""
        contacts = cast(ContactList, cast(object, CapacityContacts(301)))
        groups   = cast(GroupList, cast(object, CapacityGroups(301)))

        cases = (
            (Settings.validate_max_number_of_group_members, TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS, groups, 'members'),
            (Settings.validate_max_number_of_groups,        TFCSettingKey.MAX_NUMBER_OF_GROUPS, groups,        'groups'),
            (Settings.validate_max_number_of_contacts,      TFCSettingKey.MAX_NUMBER_OF_CONTACTS, contacts,    'contacts'),
        )

        for validator, key, collection, word in cases:
            with self.subTest(key=key):
                with self.assertRaisesRegex(SoftError, f'{word} lower than 400'):
                    validator(key, 300, collection)

        accepted_contacts = cast(ContactList, cast(object, CapacityContacts(300)))
        accepted_groups   = cast(GroupList, cast(object, CapacityGroups(300)))

        Settings.validate_max_number_of_group_members(TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
                                                      IntMaxNumberOfGroupMembers(300), accepted_groups)
        Settings.validate_max_number_of_groups(TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                                               IntMaxNumberOfGroups(300), accepted_groups)
        Settings.validate_max_number_of_contacts(TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                                                 IntMaxNumberOfContacts(300), accepted_contacts)
        Settings.validate_max_number_of_contacts(TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                                                 IntMaxNumberOfContacts(300), accepted_contacts)

    def test_integer_validation_distinguishes_padding_from_other_settings(self) -> None:
        """Require capacity multiples while accepting ordinary integer settings."""
        contacts = cast(ContactList, cast(object, CapacityContacts(0)))
        groups   = cast(GroupList, cast(object, CapacityGroups(0)))

        Settings.validate_int_setting_value(TFCSettingKey.MESSAGE_TEXT_CONTRAST,
                                            IntMessageTextContrast(51), contacts, groups)

        for key in (TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
                    TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                    TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                    TFCSettingKey.MAX_NUMBER_OF_PROFILES):
            with self.subTest(key=key):
                for invalid in (99, 4_100):
                    with self.assertRaisesRegex(SoftError, 'between 100 and 4000'):
                        Settings.validate_int_setting_value(key, Settings.to_int_setting_value(key, invalid), contacts, groups)
                with self.assertRaisesRegex(SoftError, r'positive multiples of 100\.'):
                    Settings.validate_int_setting_value(key, Settings.to_int_setting_value(key, 110), contacts, groups)
                Settings.validate_int_setting_value(key, Settings.to_int_setting_value(key, 100), contacts, groups)
                Settings.validate_int_setting_value(key, Settings.to_int_setting_value(key, 4_000), contacts, groups)

    def test_maximum_contact_capacity_survives_reloading_settings(self) -> None:
        """Save and reload the largest allowed contact capacity."""
        settings, database = self.build()
        maximum  = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX
        key      = TFCSettingKey.MAX_NUMBER_OF_CONTACTS
        contacts = cast(ContactList, cast(object, CapacityContacts(maximum)))
        groups   = cast(GroupList, cast(object, CapacityGroups(0)))

        settings.change_setting(key, str(maximum), contacts, groups)

        reloaded, _ = self.build(database.plaintext)
        self.assertEqual(reloaded.get_setting_value(key), maximum)

    def test_contact_capacity_rejects_a_profile_above_the_supported_limit(self) -> None:
        """Reject the maximum capacity when it would leave existing contacts without room."""
        maximum  = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX
        contacts = cast(ContactList, cast(object, CapacityContacts(maximum + 1)))

        with self.assertRaisesRegex(SoftError, 'contacts lower than'):
            Settings.validate_max_number_of_contacts(TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                                                     IntMaxNumberOfContacts(maximum), contacts)

    def test_category_dispatch_rejects_serial_setting_keys(self) -> None:
        """Fail closed when a typed helper receives a key owned by another schema."""
        settings, _ = self.build()
        key         = TFCSettingKey.SERIAL_BAUDRATE

        with self.assertRaisesRegex(RuntimeError, 'Unknown setting key'):
            settings.get_setting_value(key)
        with self.assertRaisesRegex(RuntimeError, 'Unknown setting key'):
            settings.set_setting_value(key, True)
        with self.assertRaisesRegex(RuntimeError, 'Unknown bool setting key'):
            settings.set_bool_setting_value(key, BoolLogMessages(True))
        with self.assertRaisesRegex(RuntimeError, 'Unknown action setting key'):
            settings._set_action_authentication(key, BoolLogMessages(True))
        with self.assertRaisesRegex(RuntimeError, 'Unknown int setting key'):
            settings.set_int_setting_value(key, IntAutoreplayTimes(1))
        with self.assertRaisesRegex(RuntimeError, 'Unknown float setting key'):
            settings.set_float_setting_value(key, FloatTMStaticDelay(1.0))
        with patch.object(settings, 'validate_str_setting_value'):
            with self.assertRaisesRegex(RuntimeError, 'Unknown str setting key'):
                settings.set_str_setting_value(key, StrAccentColor('#15ad99'))

        with self.assertRaisesRegex(RuntimeError, 'Unknown bool setting key'):
            settings.to_bool_setting_value(key, True)
        with self.assertRaisesRegex(RuntimeError, 'Unknown int setting key'):
            settings.to_int_setting_value(key, 1)
        with self.assertRaisesRegex(RuntimeError, 'Unknown float setting key'):
            settings.to_float_setting_value(key, 1.0)
        with self.assertRaisesRegex(RuntimeError, 'Unknown str setting key'):
            settings.to_str_setting_value(key, 'value')
        with self.assertRaisesRegex(RuntimeError, 'Unknown int setting key'):
            settings.get_int_setting_limits(key)
        with self.assertRaisesRegex(RuntimeError, 'Unknown float setting key'):
            settings.get_float_setting_limits(key)
        with self.assertRaisesRegex(RuntimeError, 'Unknown str setting key'):
            settings.validate_str_setting_value(key, StrAccentColor('#15ad99'))

        contacts = cast(ContactList, cast(object, CapacityContacts(0)))
        groups   = cast(GroupList, cast(object, CapacityGroups(0)))
        with patch('src.common.exceptions.graceful_exit'):
            with self.assertRaisesRegex(CriticalError, 'Invalid attribute type'):
                settings.change_setting(key, 'value', contacts, groups)

        settings.validate_traffic_masking_delay_change(TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION)

    def test_unknown_keys_fail_closed(self) -> None:
        """Reject setting names absent from the declared typed schema."""
        settings, _ = self.build()
        with self.assertRaises(ValueError):
            settings.as_setting_key('not_a_setting')
        with self.assertRaises(ValueError):
            settings.change_setting('not_a_setting',
                                    'x',
                                    cast(ContactList, cast(object, CapacityContacts(0))),
                                    cast(GroupList,   cast(object, CapacityGroups(0))))
