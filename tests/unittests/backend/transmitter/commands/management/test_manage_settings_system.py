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

from queue import Queue
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest.mock import call, Mock, patch

from src.backend.transmitter.commands.management.manage_settings_system import (
    apply_saved_setting,
    change_setting_value_on_receiver,
    change_setting_value_on_relay,
    check_setting_change_conditions,
    enqueue_initial_relay_runtime_settings,
    SETTING_CATEGORIES,
    SETTING_DESCRIPTIONS,
    SystemSettingDisplay,
    SystemSettingsBackend,
)
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.exceptions import SoftError
from src.common.launch_args import LaunchArgumentsTCB
from src.common.queues import TxQueue
from src.common.statics import FileReceptionMode, KexStatus, KeyDBMgmt, ProgramID, ProgramName, RxCommand, Separator, TFCSettingKey
from src.common.types_custom import (
    BoolAllowContactRequests,
    BoolDataDiodeSockets,
    BoolLocalTest,
    BoolLogMessages,
    BoolQubes,
    BoolRequireResends,
    BoolShowNotifications,
    BoolTrafficMasking,
    IntAutoreplayTimes,
    StrSettingValue,
)
from src.database.db_onion import OnionService
from src.database.db_settings import Settings
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.transmitter.backend_and_state.window_state import TxWindow
from tests.factories import create_contact


class Contacts:
    """Resolve real contacts for one profile."""

    def __init__(self) -> None:
        self.alice   = create_contact(kex_status=KexStatus.PUB_KEY_UNVERIFIED_TOFU)
        self.pending = create_contact('Bob', profile_pub_key=self.alice.profile_pub_key,
                                      kex_status=KexStatus.PUB_KEY_PENDING)

    def get_contact_by_address_or_nick(self, selector: str) -> Any:
        """Resolve contact selectors and raise KeyError for group selectors."""
        for contact in (self.alice, self.pending):
            if selector in (contact.nick.value, contact.onion_address):
                return contact
        raise KeyError(selector)

    def has_onion_pub_key(self, public_key: Any) -> bool:
        """Return whether a contact key is retained."""
        return public_key in (self.alice.onion_pub_key, self.pending.onion_pub_key)

    def get_contact_by_pub_key(self, public_key: Any) -> Any:
        """Resolve a retained contact key."""
        return next(contact for contact in (self.alice, self.pending)
                    if contact.onion_pub_key == public_key)


class Groups:
    """Retain one real group for traffic-masking selection."""

    def __init__(self, contacts: Contacts) -> None:
        self.group = Group(GroupName('Work'), GroupID(b'WORK'), BoolLogMessages(True),
                           BoolShowNotifications(True), [contacts.alice],
                           cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=10))), lambda: None,
                           contacts.alice.profile_pub_key)

    def get_group_by_id(self, group_id: GroupID) -> Group:
        """Resolve the configured group ID."""
        if group_id == self.group.group_id:
            return self.group
        raise KeyError(group_id)

    def has_group_id(self, group_id: GroupID) -> bool:
        """Return whether the group ID is retained."""
        return group_id == self.group.group_id


class SettingStore:
    """Expose typed setting categories and deterministic conversion hooks."""

    BOOL_SETTING_KEYS  = frozenset({TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, TFCSettingKey.TRAFFIC_MASKING})
    INT_SETTING_KEYS   = frozenset({TFCSettingKey.MAX_NUMBER_OF_CONTACTS})
    FLOAT_SETTING_KEYS = frozenset({TFCSettingKey.TM_STATIC_DELAY})
    STR_SETTING_KEYS   = frozenset({TFCSettingKey.DOUBLE_SPACE_ACTION})

    def __init__(self) -> None:
        self.traffic_masking       = BoolTrafficMasking(False)
        self.modal_key_list        = [TFCSettingKey.LOG_MESSAGES_BY_DEFAULT]
        self.defaults              = {TFCSettingKey.LOG_MESSAGES_BY_DEFAULT: True}
        self.allow_contact_requests= BoolAllowContactRequests(True)
        self.require_resends       = False
        self.autoreplay_times      = IntAutoreplayTimes(2)
        self.log_file_masking      = False
        for method_name in ('get_setting_value', 'get_int_setting_limits', 'get_float_setting_limits',
                            'parse_bool_value', 'parse_int_value', 'parse_float_value', 'parse_str_value',
                            'to_bool_setting_value', 'to_int_setting_value',
                            'to_float_setting_value', 'to_str_setting_value',
                            'validate_bool_setting_value', 'validate_int_setting_value',
                            'validate_float_setting_value', 'validate_str_setting_value',
                            'set_bool_setting_value', 'set_int_setting_value',
                            'set_float_setting_value', 'set_str_setting_value', 'store_settings'):
            setattr(self, method_name, Mock())


class Backend(SystemSettingsBackend):
    """Compose system settings with real recipients and synchronous queues."""

    settings     : Any
    gateway      : Any
    queues       : Any
    contact_list : Any
    group_list   : Any
    local_key_db : Any
    master_key   : Any
    window       : Any
    key_store    : Any

    def __init__(self) -> None:
        self.settings     = SettingStore()
        self.gateway      = SimpleNamespace(settings=Mock())
        self.gateway.settings.key_list = []
        self.queues       = SimpleNamespace(tm_recipient_list=Queue(), sender_mode=Queue(), traffic_masking=Queue(),
                                            key_store_mgmt=Queue(), sender_setting_update=Queue(), logfile_masking=Queue())
        self.contact_list = Contacts()
        self.group_list   = Groups(self.contact_list)
        self.local_key_db = SimpleNamespace(has_keyset=True)
        self.master_key   = Mock()
        self.window       = TxWindow(self.contact_list, self.group_list)
        self.key_store    = Mock()
        self.key_store.has_keyset.return_value = True
        self.selected     : list[tuple[str | GroupID, O[bool]]] = []
        self._relay_setup_accent_color = ''

    def _select_recipient(self, recipient: str | GroupID, *, queue_receiver: O[bool] = None) -> None:
        """Select a real contact or group while retaining the requested queue policy."""
        self.selected.append((recipient, queue_receiver))
        if isinstance(recipient, GroupID):
            self.window.group = self.group_list.get_group_by_id(recipient)
            return

        try:
            self.window.contact = self.contact_list.get_contact_by_address_or_nick(recipient)
        except KeyError:
            self.window.group = self.group_list.get_group_by_id(GroupID.from_string(recipient))

    def _synchronized_key_store(self) -> Any:
        """Return the deterministic sender-ordered key view."""
        return self.key_store


class TestSettingDisplaysAndLocalChanges(unittest.TestCase):
    """Test setting metadata and typed local persistence."""

    def test_validation_routes_each_type_without_persisting(self) -> None:
        """Validate converted values with their owners without changing settings."""
        backend = Backend()
        backend.gateway.settings.key_list = [TFCSettingKey.SERIAL_BAUDRATE]
        backend.validate_system_setting_change(TFCSettingKey.SERIAL_BAUDRATE, '9600')
        serial = backend.gateway.settings
        serial.parse_int_value.assert_called_once_with('9600')
        serial.to_int_setting_value.assert_called_once_with(TFCSettingKey.SERIAL_BAUDRATE,
                                                            serial.parse_int_value.return_value)
        serial.validate_int_setting_value.assert_called_once_with(TFCSettingKey.SERIAL_BAUDRATE,
                                                                  serial.to_int_setting_value.return_value)
        serial.change_setting.assert_not_called()

        cases = [(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, 'bool'),
                 (TFCSettingKey.MAX_NUMBER_OF_CONTACTS, 'int'),
                 (TFCSettingKey.TM_STATIC_DELAY, 'float'),
                 (TFCSettingKey.DOUBLE_SPACE_ACTION, 'str')]
        for key, kind in cases:
            with self.subTest(key=key):
                backend.validate_system_setting_change(key, 'value')
                parser    = getattr(backend.settings, f'parse_{kind}_value')
                converter = getattr(backend.settings, f'to_{kind}_setting_value')
                validator = getattr(backend.settings, f'validate_{kind}_setting_value')
                parser.assert_called_once_with('value')
                converter.assert_called_once_with(key, parser.return_value)
                arguments = [converter.return_value] if kind == 'bool' else [key, converter.return_value]
                if kind == 'int':
                    arguments.extend([backend.contact_list, backend.group_list])
                validator.assert_called_once_with(*arguments)
                getattr(backend.settings, f'set_{kind}_setting_value').assert_not_called()
        backend.settings.store_settings.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, 'Unknown setting key'):
            backend.validate_system_setting_change(TFCSettingKey.ACCENT_COLOR, '#112233')

    def test_validation_rejects_settings_blocked_by_masking_and_invalid_values(self) -> None:
        """Reject forbidden or invalid input before any setting can be persisted."""
        backend = Backend()
        backend.settings.traffic_masking = BoolTrafficMasking(True)
        with self.assertRaises(SoftError):
            backend.validate_system_setting_change(TFCSettingKey.MAX_NUMBER_OF_CONTACTS, '20')
        backend.settings.parse_int_value.assert_not_called()
        backend.settings.traffic_masking = BoolTrafficMasking(False)
        backend.settings.validate_int_setting_value.side_effect = SoftError('Invalid count')
        with self.assertRaisesRegex(SoftError, 'Invalid count'):
            backend.validate_system_setting_change(TFCSettingKey.MAX_NUMBER_OF_CONTACTS, '20')

        key = TFCSettingKey.MAX_NUMBER_OF_PROFILES
        backend.onion_service = Mock(spec=OnionService, profiles=range(101))
        backend.settings.INT_SETTING_KEYS |= {key}
        backend.settings.parse_int_value.side_effect            = Settings.parse_int_value
        backend.settings.to_int_setting_value.side_effect       = Settings.to_int_setting_value
        backend.settings.validate_int_setting_value.side_effect = Settings.validate_int_setting_value

        backend.validate_system_setting_change(key, '200')
        with self.assertRaisesRegex(SoftError, 'lower than 200'):
            backend.validate_system_setting_change(key, '100')
        with self.assertRaisesRegex(SoftError, 'lower than 200'):
            backend.change_system_setting(key, '100')
        backend.settings.set_int_setting_value.assert_not_called()
        backend.settings.store_settings.assert_not_called()

    def test_lists_standard_and_gateway_settings(self) -> None:
        """Append both serial settings after every modal setting."""
        backend = Backend()
        standard = SystemSettingDisplay('standard', 'Shared', True, True, 'bool', 'standard')
        gateway  = SystemSettingDisplay('gateway', 'Serial', 1, 1, 'int', 'gateway')
        with patch.object(SystemSettingsBackend, '_standard_setting_display', return_value=standard) as standard_display, \
                patch.object(SystemSettingsBackend, '_gateway_setting_display', return_value=gateway) as gateway_display:
            displays = backend.list_system_settings()
        self.assertEqual(displays, [standard, gateway, gateway])
        standard_display.assert_called_once_with(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT)
        self.assertEqual(gateway_display.call_count, 2)

    def test_standard_and_gateway_displays_include_kind_limits_and_description(self) -> None:
        """Expose the exact current/default values and numeric editor bounds."""
        backend = Backend()
        backend.settings.get_setting_value.return_value = False
        backend.settings.get_int_setting_limits.return_value = (1, 9)
        backend.settings.defaults[TFCSettingKey.MAX_NUMBER_OF_CONTACTS] = 3
        standard = backend._standard_setting_display(TFCSettingKey.MAX_NUMBER_OF_CONTACTS)  # noqa: SLF001
        self.assertEqual(standard,
                         SystemSettingDisplay(TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                                              SETTING_CATEGORIES[TFCSettingKey.MAX_NUMBER_OF_CONTACTS],
                                              False, 3, 'int',
                                              SETTING_DESCRIPTIONS[TFCSettingKey.MAX_NUMBER_OF_CONTACTS], 1, 9))

        backend.gateway.settings.get_setting_value.return_value = '9600'
        backend.gateway.settings.defaults = {TFCSettingKey.SERIAL_BAUDRATE: '4800'}
        backend.gateway.settings.get_int_setting_limits.return_value = (1200, 115200)
        serial = backend._gateway_setting_display(TFCSettingKey.SERIAL_BAUDRATE)  # noqa: SLF001
        self.assertEqual((serial.value, serial.default, serial.minimum, serial.maximum, serial.kind),
                         (9600, 4800, 1200, 115200, 'int'))

    def test_setting_kind_and_limits_cover_every_scalar_category(self) -> None:
        """Map each typed setting family and reject an unclassified key."""
        backend = Backend()
        backend.settings.get_int_setting_limits.return_value = (1, 2)
        backend.settings.get_float_setting_limits.return_value = (SimpleNamespace(value=0.1), SimpleNamespace(value=1.5))
        cases = [(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, 'bool', (None, None)),
                 (TFCSettingKey.MAX_NUMBER_OF_CONTACTS, 'int', (1, 2)),
                 (TFCSettingKey.TM_STATIC_DELAY, 'float', (0.1, 1.5)),
                 (TFCSettingKey.DOUBLE_SPACE_ACTION, 'str', (None, None))]
        for key, kind, limits in cases:
            with self.subTest(key=key):
                self.assertEqual(backend._setting_kind(key), kind)  # noqa: SLF001
                self.assertEqual(backend._setting_limits(key), limits)  # noqa: SLF001
        with self.assertRaisesRegex(RuntimeError, 'Unknown setting key'):
            backend._setting_kind(TFCSettingKey.ACCENT_COLOR)  # noqa: SLF001

    def test_local_change_routes_gateway_and_all_encrypted_scalar_types(self) -> None:
        """Run the appropriate parse, conversion, validation, setter, and persistence chain."""
        backend = Backend()
        backend.gateway.settings.key_list = [TFCSettingKey.SERIAL_BAUDRATE]
        backend._change_setting_value_locally(TFCSettingKey.SERIAL_BAUDRATE, StrSettingValue('9600'))  # noqa: SLF001
        backend.gateway.settings.change_setting.assert_called_once_with(TFCSettingKey.SERIAL_BAUDRATE, '9600')

        cases = [(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, 'bool'),
                 (TFCSettingKey.MAX_NUMBER_OF_CONTACTS, 'int'),
                 (TFCSettingKey.TM_STATIC_DELAY, 'float'),
                 (TFCSettingKey.DOUBLE_SPACE_ACTION, 'str')]
        for key, kind in cases:
            parsed = object()
            typed  = object()
            getattr(backend.settings, f'parse_{kind}_value').return_value = parsed
            getattr(backend.settings, f'to_{kind}_setting_value').return_value = typed
            with self.subTest(key=key):
                backend._change_setting_value_locally(key, StrSettingValue('value'))  # noqa: SLF001
            getattr(backend.settings, f'parse_{kind}_value').assert_called_with('value')
            getattr(backend.settings, f'to_{kind}_setting_value').assert_called_with(key, parsed)
            getattr(backend.settings, f'set_{kind}_setting_value').assert_called_with(key, typed)
        self.assertEqual(backend.settings.store_settings.call_count, 4)

        with self.assertRaisesRegex(RuntimeError, 'Unknown setting key'):
            backend._change_setting_value_locally(TFCSettingKey.ACCENT_COLOR, StrSettingValue('#112233'))  # noqa: SLF001


    def test_resend_change_saves_gateway_json_before_updating_runtime(self) -> None:
        """Keep the runtime value and encrypted settings intact when the JSON write fails."""
        backend = Backend()
        backend.settings.BOOL_SETTING_KEYS |= {TFCSettingKey.REQUIRE_RESENDS}
        backend.settings.to_bool_setting_value.return_value = BoolRequireResends(True)
        backend.gateway.settings.set_require_resends.side_effect = OSError('disk error')
        with self.assertRaisesRegex(OSError, 'disk error'):
            backend._change_setting_value_locally(TFCSettingKey.REQUIRE_RESENDS, StrSettingValue('true'))
        backend.settings.set_bool_setting_value.assert_not_called()

        backend.gateway.settings.set_require_resends.side_effect = None
        backend._change_setting_value_locally(TFCSettingKey.REQUIRE_RESENDS, StrSettingValue('true'))
        backend.gateway.settings.set_require_resends.assert_called_with(True)
        backend.settings.set_bool_setting_value.assert_called_once_with(TFCSettingKey.REQUIRE_RESENDS, True)
        backend.settings.store_settings.assert_not_called()


class TestSystemSettingChanges(unittest.TestCase):
    """Test setting ownership, masking restrictions, and update order."""

    def test_change_shared_setting_updates_local_relay_receiver_and_effects(self) -> None:
        """Update every owner of a shared setting and return the display value."""
        backend = Backend()
        display = SystemSettingDisplay('x', 'Shared', True, True, 'bool', 'x')
        with patch.object(SystemSettingsBackend, '_change_setting_value_locally') as local, \
                patch.object(SystemSettingsBackend, '_standard_setting_display', return_value=display), \
                patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_relay') as relay, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_receiver') as receiver, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.apply_saved_setting') as effects:
            result = backend.change_system_setting(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, 'false')
        self.assertIs(result, display)
        local.assert_called_once_with(TFCSettingKey.LOG_MESSAGES_BY_DEFAULT, 'false')
        relay.assert_called_once()
        receiver.assert_called_once()
        effects.assert_called_once()

    def test_default_file_reception_saves_and_sends_one_mode_byte(self) -> None:
        """Keep the saved default and its Receiver command in sync for every choice."""
        backend   = Backend()
        arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX, BoolLocalTest(False),
                                       BoolDataDiodeSockets(False), BoolQubes(False))
        database = Mock(path_to_db='')
        with patch('src.database.db_settings.TFCEncryptedDatabase', return_value=database):
            backend.settings = Settings(backend.master_key, arguments)

        key = TFCSettingKey.ACCEPT_FILES_BY_DEFAULT
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_command') as queue:
            for mode in FileReceptionMode:
                with self.subTest(mode=mode):
                    backend.validate_system_setting_change(key, str(mode.value))
                    display = backend.change_system_setting(key, str(mode.value))
                    command = queue.call_args.args[2]
                    self.assertIs(display.value, mode)
                    self.assertEqual(display.kind, 'file_reception')
                    self.assertEqual(command.command_bytes, key.encode() + Separator.US_BYTE + bytes([mode.value]))

    def test_failed_setting_write_restores_previous_value_and_skips_updates(self) -> None:
        """Keep log file masking disabled locally and at Receiver when persistence fails."""
        backend   = Backend()
        arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX, BoolLocalTest(False),
                                       BoolDataDiodeSockets(False), BoolQubes(False))

        database = Mock(path_to_db='')
        with patch('src.database.db_settings.TFCEncryptedDatabase', return_value=database):
            settings = Settings(backend.master_key, arguments)

        backend.settings = settings

        previous = settings.serialize()
        database.store_database.reset_mock()
        database.store_database.side_effect = OSError('settings write failed')
        with (
            patch('src.backend.transmitter.commands.management.manage_settings_system.'
                  'change_setting_value_on_receiver') as receiver,
            self.assertRaisesRegex(OSError, 'settings write failed'),
        ):
            backend.change_system_setting(TFCSettingKey.LOG_FILE_MASKING, 'true')

        database.store_database.assert_called_once()
        self.assertNotEqual(database.store_database.call_args.args[0], previous)
        self.assertEqual(settings.serialize(), previous)
        self.assertFalse(settings.log_file_masking)
        self.assertTrue(backend.queues.logfile_masking.empty())
        receiver.assert_not_called()

    def test_traffic_masking_receiver_update_precedes_local_change_and_skips_duplicate(self) -> None:
        """Queue masking mode to Receiver before changing sender-visible local state."""
        backend = Backend()
        order: list[str] = []
        with patch.object(SystemSettingsBackend, '_change_setting_value_locally', side_effect=lambda *_: order.append('local')), \
                patch.object(SystemSettingsBackend, '_standard_setting_display', return_value=Mock()), \
                patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_receiver',
                      side_effect=lambda *_: order.append('receiver')) as receiver, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_relay'), \
                patch('src.backend.transmitter.commands.management.manage_settings_system.apply_saved_setting'):
            backend.change_system_setting(TFCSettingKey.TRAFFIC_MASKING, 'true')
        self.assertEqual(order, ['receiver', 'local'])
        receiver.assert_called_once()

    def test_local_and_gateway_settings_do_not_emit_remote_updates(self) -> None:
        """Keep Transmitter preferences local and return serial settings from their owner."""
        backend = Backend()
        gateway_display = Mock()
        backend.gateway.settings.key_list = [TFCSettingKey.SERIAL_BAUDRATE]
        with patch.object(SystemSettingsBackend, '_change_setting_value_locally'), \
                patch.object(SystemSettingsBackend, '_standard_setting_display', return_value=Mock()), \
                patch.object(SystemSettingsBackend, '_gateway_setting_display', return_value=gateway_display), \
                patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_relay') as relay, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_receiver') as receiver, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.apply_saved_setting'):
            local_result = backend.change_system_setting(TFCSettingKey.CONFIRM_TM_FILES, 'false')
            gateway_result = backend.change_system_setting(TFCSettingKey.SERIAL_BAUDRATE, '9600')
        self.assertIsNotNone(local_result)
        self.assertIs(gateway_result, gateway_display)
        relay.assert_called_once()
        receiver.assert_called_once()

    def test_psk_cost_changes_are_persisted_only_on_transmitter(self) -> None:
        """Save the three Argon2 costs locally without producing settings commands."""
        backend   = Backend()
        arguments = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX, BoolLocalTest(False),
                                       BoolDataDiodeSockets(False), BoolQubes(False))
        database  = Mock(path_to_db='')
        with patch('src.database.db_settings.TFCEncryptedDatabase', return_value=database):
            backend.settings = Settings(backend.master_key, arguments)

        self.assertEqual(backend.settings.psk_time_cost, 25)
        with self.assertRaisesRegex(SoftError, 'between 1 and 4294967295'):
            backend.validate_system_setting_change(TFCSettingKey.PSK_TIME_COST, '4294967296')

        costs = {TFCSettingKey.PSK_TIME_COST   : 2**32 - 1,
                 TFCSettingKey.PSK_MEMORY_COST : 1536 * 1024,
                 TFCSettingKey.PSK_PARALLELISM : 4}
        with patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_relay') as relay, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_receiver') as receiver:
            for key, value in costs.items():
                display = backend.change_system_setting(key, str(value))
                self.assertEqual(display.value, value)
                self.assertEqual(display.category, 'Transmitter')
                if key == TFCSettingKey.PSK_TIME_COST:
                    self.assertEqual(display.maximum, 2**32 - 1)
        relay.assert_not_called()
        receiver.assert_not_called()
        self.assertEqual(database.store_database.call_count, 4)

    def test_psk_memory_display_uses_available_ram(self) -> None:
        """Report a separate editor limit while preserving the stored memory cost."""
        backend = Backend()
        key     = TFCSettingKey.PSK_MEMORY_COST
        backend.settings.INT_SETTING_KEYS |= {key}
        backend.settings.defaults[key] = 512 * 1024
        backend.settings.get_setting_value.return_value = 512 * 1024
        backend.settings.get_int_setting_limits.return_value = (128 * 1024, 1024 * 1024**2)
        with patch('src.backend.transmitter.commands.management.manage_settings_system.get_available_memory',
                   side_effect=[256 * 1024, RuntimeError()]):
            self.assertEqual(backend._standard_setting_display(key).maximum, 256 * 1024)
            display = backend._standard_setting_display(key)
        self.assertEqual(display.maximum, 0)
        self.assertEqual(display.value, 512 * 1024)
        self.assertEqual(display.description, 'Memory cost (make sure contact has this amount of free RAM beforehand)')

    def test_masking_change_policy_allows_safe_values_and_rejects_remote_changes(self) -> None:
        """Allow local preferences and masking shutdown while rejecting other mutations."""
        backend = Backend()
        backend.settings.traffic_masking = BoolTrafficMasking(True)
        backend._validate_setting_change_during_traffic_masking(TFCSettingKey.TRAFFIC_MASKING, ' FALSE ')  # noqa: SLF001
        backend._validate_setting_change_during_traffic_masking(TFCSettingKey.MESSAGE_TEXT_CONTRAST, '10')  # noqa: SLF001
        backend._validate_setting_change_during_traffic_masking(TFCSettingKey.CONFIRM_TM_FILES, 'false')  # noqa: SLF001
        with self.assertRaisesRegex(SoftError, 'disabled during traffic masking'):
            backend._validate_setting_change_during_traffic_masking(  # noqa: SLF001
                TFCSettingKey.ALLOW_CONTACT_REQUESTS, 'false')
        backend.settings.traffic_masking = BoolTrafficMasking(False)
        backend._validate_setting_change_during_traffic_masking(  # noqa: SLF001
            TFCSettingKey.ALLOW_CONTACT_REQUESTS, 'false')


class TestDisplayPreferenceDelivery(unittest.TestCase):
    """Test accent and secondary-identifier command delivery."""

    def test_accent_color_queues_receiver_and_relay(self) -> None:
        """Deliver the validated accent color to both computers."""
        backend = Backend()
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_command') as receiver, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.queue_relay_datagram') as relay:
            backend.set_accent_color('#112233')
            command = receiver.call_args.args[2]
            self.assertEqual(command.raw_bytes[:2], bytes(RxCommand.SET_ACCENT_COLOR))
            self.assertEqual(command.command_bytes, b'#112233')
            self.assertIsInstance(relay.call_args.args[1], DatagramSetAccentColor)
        self.assertEqual(backend._relay_setup_accent_color, '#112233')  # noqa: SLF001

    def test_accent_and_scopes_skip_receiver_without_local_key(self) -> None:
        """Stage Relay accent state but avoid encrypted commands before Local Key setup."""
        backend = Backend()
        backend.local_key_db.has_keyset = False
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_command') as receiver, \
                patch('src.backend.transmitter.commands.management.manage_settings_system.queue_relay_datagram') as relay:
            backend.set_accent_color('#112233')
            backend.set_contact_address_scope('nowhere')
        receiver.assert_not_called()
        self.assertEqual(relay.call_count, 1)

    def test_settings_command_boundary_and_composition_hooks(self) -> None:
        """Delegate Receiver commands and require recipient and KeyStore composition."""
        backend = Backend()
        command = Mock()
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_command') as queue:
            backend._queue_settings_command(command)  # noqa: SLF001
        queue.assert_called_once_with(backend.settings, backend.queues, command)

        incomplete = SystemSettingsBackend()
        with self.assertRaises(NotImplementedError):
            incomplete._select_recipient('Alice')  # noqa: SLF001
        with self.assertRaises(NotImplementedError):
            incomplete._synchronized_key_store()  # noqa: SLF001

    def test_display_scopes_validate_and_queue_exact_ascii_payloads(self) -> None:
        """Reject unknown scope values and queue all three validated scope commands."""
        backend = Backend()
        valid_secondary = SecondaryIdentifierVisibility.HIDDEN.value
        valid_profile   = ProfileAddressVisibility.HIDDEN.value
        with patch.object(SystemSettingsBackend, '_queue_settings_command') as queue:
            backend.set_contact_address_scope(valid_secondary)
            backend.set_group_id_scope(valid_secondary)
            backend.set_profile_address_scope(valid_profile)
        self.assertEqual([item.args[0].command_bytes for item in queue.call_args_list],
                         [value.encode('ascii') for value in
                          (valid_secondary, valid_secondary, valid_profile)])
        for setter, message in [(backend.set_contact_address_scope, 'contact address'),
                                (backend.set_group_id_scope, 'group ID'),
                                (backend.set_profile_address_scope, 'profile address')]:
            with self.subTest(setter=setter), self.assertRaisesRegex(SoftError, message):
                setter('invalid')


class TestTrafficMaskingRecipient(unittest.TestCase):
    """Test key validation and global recipient binding for traffic masking."""

    def test_toggle_requires_local_key_and_prepared_contacts(self) -> None:
        """Validate recipient keys before enabling and bind only after the setting succeeds."""
        backend = Backend()
        backend.local_key_db.has_keyset = False
        with self.assertRaisesRegex(RuntimeError, 'Complete Local Key'):
            backend.set_traffic_masking('Alice', True)
        backend.local_key_db.has_keyset = True
        display = Mock()
        with patch.object(SystemSettingsBackend, 'change_system_setting', return_value=display) as change, \
                patch.object(SystemSettingsBackend, 'queue_traffic_masking_recipient') as queue:
            self.assertIs(backend.set_traffic_masking('Alice', True), display)
            queue.assert_called_once_with('Alice', window_contacts=[backend.contact_list.alice], queue_receiver=True)
            self.assertIs(backend.set_traffic_masking('', False), display)
        self.assertEqual(change.call_args_list,
                         [call(TFCSettingKey.TRAFFIC_MASKING, 'true'),
                          call(TFCSettingKey.TRAFFIC_MASKING, 'false')])

    def test_toggle_detects_missing_prepared_state(self) -> None:
        """Reject an invalid internal contact resolver result before binding sender state."""
        backend = Backend()
        with patch.object(SystemSettingsBackend, '_traffic_masking_window_contacts', return_value=None), \
                patch.object(SystemSettingsBackend, '_validate_traffic_masking_contacts'), \
                patch.object(SystemSettingsBackend, 'change_system_setting', return_value=Mock()), \
                self.assertRaisesRegex(RuntimeError, 'were not prepared'):
            backend.set_traffic_masking('Alice', True)

    def test_queue_recipient_ignores_disabled_mode_and_binds_exact_contact(self) -> None:
        """Select, lock, and queue the validated contact plus optional Receiver selection."""
        backend = Backend()
        backend.queue_traffic_masking_recipient('Alice')
        self.assertTrue(backend.queues.tm_recipient_list.empty())

        backend.settings.traffic_masking = BoolTrafficMasking(True)
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_command') as receiver:
            backend.queue_traffic_masking_recipient('Alice', queue_receiver=True)
        self.assertEqual(backend.selected, [('Alice', False)])
        self.assertEqual(backend.queues.tm_recipient_list.get_nowait(), [backend.contact_list.alice])
        self.assertEqual(receiver.call_args.args[2].command_bytes, backend.window.uid_bytes)

    def test_recipient_lock_rejects_cross_conversation_and_reuses_prevalidated_contacts(self) -> None:
        """Preserve the existing lock and avoid repeating caller-owned validation."""
        backend = Backend()
        backend.settings.traffic_masking = BoolTrafficMasking(True)
        backend.window.contact = backend.contact_list.alice
        backend.window.bind_traffic_masking()
        with self.assertRaisesRegex(RuntimeError, 'already bound'):
            backend.queue_traffic_masking_recipient(backend.group_list.group.group_id.hr_value)
        with patch.object(SystemSettingsBackend, '_validate_traffic_masking_contacts') as validate:
            backend.queue_traffic_masking_recipient('Alice', window_contacts=[backend.contact_list.alice])
        validate.assert_not_called()

    def test_contact_and_group_resolution_reject_pending_or_empty_destinations(self) -> None:
        """Resolve established contacts and nonempty groups at the recipient boundary."""
        backend = Backend()
        self.assertEqual(backend._traffic_masking_window_contacts('Alice'), [backend.contact_list.alice])  # noqa: SLF001
        group_id = backend.group_list.group.group_id
        for recipient in (group_id.hr_value, group_id):
            with self.subTest(recipient=recipient):
                self.assertEqual(backend._traffic_masking_window_contacts(recipient),
                                 [backend.contact_list.alice])  # noqa: SLF001
        with self.assertRaisesRegex(RuntimeError, 'Complete key exchange'):
            backend._traffic_masking_window_contacts('Bob')  # noqa: SLF001
        backend.group_list.group.remove_members([backend.contact_list.alice.onion_pub_key])
        with self.assertRaisesRegex(RuntimeError, 'Add members'):
            backend._traffic_masking_window_contacts(backend.group_list.group.group_id.hr_value)  # noqa: SLF001

    def test_uid_matching_properties_and_required_lock_cover_failures(self) -> None:
        """Compare profile-scoped UIDs and expose the trusted lock label and identity."""
        backend = Backend()
        alice_uid = backend._traffic_masking_window_uid('Alice')  # noqa: SLF001
        group_uid = backend._traffic_masking_window_uid(backend.group_list.group.group_id.hr_value)  # noqa: SLF001
        self.assertNotEqual(alice_uid, group_uid)
        self.assertTrue(backend.traffic_masking_allows_recipient('invalid'))
        backend.settings.traffic_masking = BoolTrafficMasking(True)
        self.assertFalse(backend.traffic_masking_allows_recipient('Alice'))
        backend.window.contact = backend.contact_list.alice
        backend.window.bind_traffic_masking()
        self.assertTrue(backend.traffic_masking_allows_recipient('Alice'))
        self.assertFalse(backend.traffic_masking_allows_recipient('invalid'))
        self.assertEqual(backend.traffic_masking_target_name, 'Alice')
        self.assertEqual(backend.traffic_masking_target_uid, alice_uid)
        backend._require_traffic_masking_recipient('Alice')  # noqa: SLF001
        with self.assertRaisesRegex(RuntimeError, 'locked to another'):
            backend._require_traffic_masking_recipient(backend.group_list.group.group_id.hr_value)  # noqa: SLF001

    def test_target_profile_tracks_bound_contacts_and_cleared_lock(self) -> None:
        """Expose the profile that owns the bound contact and clear it with the lock."""
        backend = Backend()
        self.assertIsNone(backend.traffic_masking_target_profile)
        backend.window.contact = backend.contact_list.alice
        backend.window.bind_traffic_masking()
        self.assertEqual(backend.traffic_masking_target_profile,
                         backend.contact_list.alice.profile_pub_key.public_bytes_raw.hex())
        backend.window.clear_traffic_masking_lock()
        self.assertIsNone(backend.traffic_masking_target_profile)

    def test_missing_contact_keys_name_every_unready_recipient(self) -> None:
        """Require a profile-scoped keyset for each traffic-masking destination."""
        backend = Backend()
        backend.key_store.has_keyset.return_value = False
        with self.assertRaisesRegex(RuntimeError, 'Alice, Bob'):
            backend._validate_traffic_masking_contacts(  # noqa: SLF001
                [backend.contact_list.alice, backend.contact_list.pending])
        backend.key_store.has_keyset.return_value = True
        backend._validate_traffic_masking_contacts([backend.contact_list.alice])  # noqa: SLF001
        backend.key_store.has_keyset.assert_called_with(backend.contact_list.alice.onion_pub_key,
                                                       backend.contact_list.alice.profile_pub_key)


class TestSettingChangeHelpers(unittest.TestCase):
    """Test authentication and which stores and workers receive setting updates."""

    def test_serial_notification_changes_update_gateway_and_notify_relay_and_receiver(self) -> None:
        """Apply each saved warning threshold to the local interface and both peers."""
        for key, value in ((TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, '30'),
                           (TFCSettingKey.DEAD_INTERFACE_PACKET_THLD, '5')):
            with self.subTest(key=key):
                backend = Backend()
                backend.gateway.configure_serial_notifications = Mock()

                display = Mock()
                with patch.object(SystemSettingsBackend, '_change_setting_value_locally') as local, \
                        patch.object(SystemSettingsBackend, '_standard_setting_display', return_value=display), \
                        patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_relay') as relay, \
                        patch('src.backend.transmitter.commands.management.manage_settings_system.change_setting_value_on_receiver') as receiver:
                    self.assertIs(backend.change_system_setting(key, value), display)
                local.assert_called_once_with(key, StrSettingValue(value))
                backend.gateway.configure_serial_notifications.assert_called_once_with(backend.settings)
                relay.assert_called_once_with(key, StrSettingValue(value), backend.queues, backend.settings)
                receiver.assert_called_once_with(key, StrSettingValue(value), backend.queues, backend.settings)

    def test_change_conditions_enforce_masking_and_log_access_authentication(self) -> None:
        """Reject omitted masked settings and denied authentication."""
        master_key = Mock()
        master_key.authenticate_action.return_value = False
        masked = SimpleNamespace(traffic_masking=True)
        with self.assertRaisesRegex(SoftError, "Can't change"):
            check_setting_change_conditions(TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                                            cast(Settings, cast(object, masked)), master_key)
        unmasked = SimpleNamespace(traffic_masking=False)
        with self.assertRaisesRegex(SoftError, 'No permission'):
            check_setting_change_conditions(TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
                                            cast(Settings, cast(object, unmasked)), master_key)
        master_key.authenticate_action.return_value = True
        check_setting_change_conditions(TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
                                        cast(Settings, cast(object, unmasked)), master_key)

    def test_relay_setting_uses_effective_typed_values_and_ignores_local_keys(self) -> None:
        """Serialize each Relay-owned setting from its validated local value."""
        settings = SimpleNamespace(allow_contact_requests=BoolAllowContactRequests(False),
                                   require_resends=True,
                                   autoreplay_times=IntAutoreplayTimes(3))
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_relay_datagram') as queue:
            change_setting_value_on_relay(TFCSettingKey.CONFIRM_TM_FILES, StrSettingValue('true'),
                                          cast(TxQueue, object()), cast(Settings, cast(object, settings)))
            queue.assert_not_called()
            cases = [(TFCSettingKey.ALLOW_CONTACT_REQUESTS, b'\x00'),
                     (TFCSettingKey.REQUIRE_RESENDS, b'\x01'),
                     (TFCSettingKey.AUTOREPLAY_TIMES, b'3'),
                     (TFCSettingKey.SERIAL_BAUDRATE, b'9600'),
                     (TFCSettingKey.SERIAL_ERROR_CORRECTION, b'5')]
            for key, expected in cases:
                supplied = StrSettingValue(expected.decode()) if key in (
                    TFCSettingKey.SERIAL_BAUDRATE, TFCSettingKey.SERIAL_ERROR_CORRECTION) else StrSettingValue('ignored')
                change_setting_value_on_relay(key, supplied,
                                              cast(TxQueue, object()), cast(Settings, cast(object, settings)))
                datagram = queue.call_args.args[1]
                self.assertIsInstance(datagram, DatagramRelayChangeSetting)
                self.assertEqual(datagram.setting_key, key)
                self.assertEqual(datagram.setting_value, expected)

    def test_receiver_setting_serializes_exact_header_separator_and_value(self) -> None:
        """Bind the setting key and value in one encrypted Receiver command."""
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_command') as queue:
            change_setting_value_on_receiver(TFCSettingKey.TM_STATIC_DELAY, StrSettingValue('1.5'),
                                             cast(TxQueue, object()), cast(Settings, object()))
        command = queue.call_args.args[2]
        self.assertEqual(command.raw_bytes[:2], bytes(RxCommand.CH_SETTING))
        self.assertEqual(command.command_bytes,
                         TFCSettingKey.TM_STATIC_DELAY.encode() + Separator.US_BYTE + b'1.5')

    def test_saved_settings_update_their_stores_and_worker_queues(self) -> None:
        """Update only the stores and worker queues owned by each setting."""
        queues = SimpleNamespace(key_store_mgmt=Queue(), sender_mode=Queue(), traffic_masking=Queue(),
                                 sender_setting_update=Queue(), logfile_masking=Queue())
        contacts = Mock()
        groups   = Mock()
        window   = Mock(spec=TxWindow)
        settings = SimpleNamespace(traffic_masking=False, require_resends=True, max_number_of_contacts=20,
                                   autoreplay_times=IntAutoreplayTimes(4),
                                   log_file_masking=True)
        keys = [TFCSettingKey.MAX_NUMBER_OF_CONTACTS, TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS, TFCSettingKey.TRAFFIC_MASKING,
                TFCSettingKey.REQUIRE_RESENDS, TFCSettingKey.AUTOREPLAY_TIMES,
                TFCSettingKey.LOG_FILE_MASKING]
        for key in keys:
            apply_saved_setting(key, cast(TxQueue, cast(object, queues)), contacts, groups,
                                cast(Settings, cast(object, settings)), window)
        contacts.store_contacts.assert_called_once_with()
        self.assertEqual(queues.key_store_mgmt.get_nowait(), (KeyDBMgmt.UPDATE_ROW_COUNT, 20))
        self.assertEqual(groups.store_groups.call_count, 2)
        self.assertFalse(queues.sender_mode.get_nowait())
        self.assertFalse(queues.traffic_masking.get_nowait())
        window.clear_traffic_masking_lock.assert_called_once_with()
        window.deselect.assert_called_once_with()
        self.assertEqual([queues.sender_setting_update.get_nowait() for _ in range(2)],
                         [(TFCSettingKey.REQUIRE_RESENDS, True),
                          (TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(4))])
        self.assertTrue(queues.logfile_masking.get_nowait())

        settings.traffic_masking = True
        window.reset_mock()
        apply_saved_setting(TFCSettingKey.TRAFFIC_MASKING, cast(TxQueue, cast(object, queues)), contacts, groups,
                            cast(Settings, cast(object, settings)), window)
        window.clear_traffic_masking_lock.assert_not_called()
        window.deselect.assert_called_once_with()

    def test_initial_runtime_settings_are_queued_as_one_atomic_datagram(self) -> None:
        """Replay all Relay-owned runtime policy in one setup message."""
        settings = SimpleNamespace(allow_contact_requests=True, require_resends=False,
                                   autoreplay_times=IntAutoreplayTimes(2))
        with patch('src.backend.transmitter.commands.management.manage_settings_system.queue_relay_datagram') as queue:
            enqueue_initial_relay_runtime_settings(cast(Settings, cast(object, settings)), cast(TxQueue, object()))
        queue.assert_called_once()
        datagram = queue.call_args.args[1]
        self.assertIsInstance(datagram, DatagramRelayRuntimeSettings)
        self.assertTrue(datagram.allow_contact_requests)
        self.assertFalse(datagram.require_resends)
        self.assertEqual(datagram.autoreplay_times, 2)


if __name__ == '__main__':
    unittest.main()
