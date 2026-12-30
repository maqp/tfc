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

from datetime import datetime
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock

from src.backend.receiver.commands.management.manage_settings_system import change_setting
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.queues import RxQueue
from src.common.statics import RxCommand, Separator, TFCSettingKey
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.window_state import WindowList


class TestChangeSetting(unittest.TestCase):
    """Test parsing, ownership, feedback, and dependent persistence."""

    def setUp(self) -> None:
        """Create independently observable Receiver collaborators."""
        self.ts = datetime(2026, 1, 2)
        self.messages: list[tuple[Any, ...]] = []
        self.window_list  = SimpleNamespace(sys_msg_win=SimpleNamespace(add_new_system_message=lambda *args, **kwargs: self.messages.append(args + (kwargs,))))
        self.contact_list = SimpleNamespace(store_contacts=Mock(), begin_key_exchange=Mock(), end_key_exchange=Mock())
        self.group_list   = SimpleNamespace(store_groups=Mock())
        self.settings     = SimpleNamespace(key_list=[TFCSettingKey.REQUIRE_RESENDS,
                                                      TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                                                      TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
                                                      TFCSettingKey.MAX_NUMBER_OF_GROUPS],
                                            require_resends=False,
                                            change_setting=Mock(),
                                            store_settings=Mock(),
                                            begin_contact_capacity_update=Mock(),
                                            end_contact_capacity_update=Mock())
        self.gateway   = SimpleNamespace(settings=SimpleNamespace(key_list=[TFCSettingKey.SERIAL_BAUDRATE], change_setting=Mock()))
        self.key_store = SimpleNamespace(store_keys              = Mock(),
                                         begin_key_exchange      = Mock(),
                                         end_key_exchange        = Mock(),
                                         verify_rekeyed_database = Mock())
        self.queues    = SimpleNamespace()

    @staticmethod
    def command(setting: str, value: str) -> SerializedCommand:
        """Serialize one setting/value pair independently."""
        return SerializedCommand(RxCommand.CH_SETTING,
                                 setting.encode() + bytes(Separator.US_BYTE) + value.encode())

    def invoke(self, command: SerializedCommand) -> None:
        """Call the handler with the standard collaborators."""
        change_setting(command,
                       self.ts,
                       cast(WindowList, cast(object, self.window_list)),
                       cast(ContactList, cast(object, self.contact_list)),
                       cast(GroupList, cast(object, self.group_list)),
                       cast(Settings, cast(object, self.settings)),
                       cast(KeyStore, cast(object, self.key_store)),
                       cast(Gateway, cast(object, self.gateway)),
                       cast(RxQueue, cast(object, self.queues)))

    def test_standard_setting_changes_local_store_and_reports_exact_value(self) -> None:
        """Delegate a Receiver-owned key and publish trusted system feedback."""
        command = self.command(TFCSettingKey.MAX_NUMBER_OF_GROUPS, '12')
        self.invoke(command)
        self.settings.change_setting.assert_called_once_with(TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                                                             '12',
                                                             self.contact_list,
                                                             self.group_list)
        self.gateway.settings.change_setting.assert_not_called()
        self.group_list.store_groups.assert_called_once_with()
        self.assertEqual(self.messages, [(self.ts,
                                          "Changed setting 'max_number_of_groups' to '12'.",
                                          {})])

    def test_file_reception_default_requires_one_valid_mode_byte(self) -> None:
        """Use the mode byte when saving the Receiver's default for new contacts."""
        key = TFCSettingKey.ACCEPT_FILES_BY_DEFAULT
        self.settings.key_list.append(key)
        prefix = key.encode() + Separator.US_BYTE

        self.invoke(SerializedCommand(RxCommand.CH_SETTING, prefix + b'\x01'))
        self.settings.change_setting.assert_called_once_with(key, '1', self.contact_list, self.group_list)
        self.settings.change_setting.reset_mock()

        for invalid in (b'', b'\x03', b'10', b'true', b'false'):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(SoftError, 'invalid setting data'):
                self.invoke(SerializedCommand(RxCommand.CH_SETTING, prefix + invalid))
        self.settings.change_setting.assert_not_called()

    def test_gateway_setting_changes_only_gateway_owner(self) -> None:
        """Route serial configuration without mutating Receiver settings."""
        self.invoke(self.command(TFCSettingKey.SERIAL_BAUDRATE, '9600'))
        self.gateway.settings.change_setting.assert_called_once_with(TFCSettingKey.SERIAL_BAUDRATE, '9600')
        self.settings.change_setting        .assert_not_called()
        self.contact_list.store_contacts    .assert_not_called()
        self.group_list.store_groups        .assert_not_called()

    def test_require_resends_changes_setting_without_receiver_blocking_updates(self) -> None:
        """Persist Relay's policy without creating a Receiver dispatcher update."""
        self.settings.require_resends = True
        self.invoke(self.command(TFCSettingKey.REQUIRE_RESENDS, 'true'))
        self.settings.change_setting.assert_called_once_with(TFCSettingKey.REQUIRE_RESENDS,
                                                             'true', self.contact_list, self.group_list)
        self.assertFalse(hasattr(self.queues, 'dispatcher_setting_updates'))

    def test_capacity_changes_rewrite_their_fixed_length_databases(self) -> None:
        """Persist padded contact/key or group databases after limit changes."""
        self.invoke(self.command(TFCSettingKey.MAX_NUMBER_OF_CONTACTS, '20'))
        self.settings.change_setting.assert_called_once_with(TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                                                             '20',
                                                             self.contact_list,
                                                             self.group_list,
                                                             store=False)
        self.settings.store_settings.assert_called_once_with()
        self.contact_list.store_contacts.assert_called_once_with()
        self.key_store.store_keys.assert_called_once_with()
        migration = self.contact_list.begin_key_exchange.return_value
        migration.commit_contact_capacity.assert_called_once_with()
        migration.complete.assert_called_once_with(self.key_store.verify_rekeyed_database)
        for setting in (TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
                        TFCSettingKey.MAX_NUMBER_OF_GROUPS):
            self.invoke(self.command(setting, '20'))
        self.assertEqual(self.group_list.store_groups.call_count, 2)

    def test_replay_count_uses_effective_setting_after_persistence(self) -> None:
        """Publish the validated replay count to the shared serial counter."""
        self.settings.key_list.append(TFCSettingKey.AUTOREPLAY_TIMES)
        self.settings.autoreplay_times = 2
        self.queues.serial_replay_count = SimpleNamespace(value=2)

        def change_replay_count(*args: object) -> None:
            """Observe the old counter before persisting the new setting."""
            self.assertEqual(args, (TFCSettingKey.AUTOREPLAY_TIMES, '5', self.contact_list, self.group_list))
            self.assertEqual(self.queues.serial_replay_count.value, 2)
            self.assertEqual(self.messages, [])
            self.settings.autoreplay_times = 5

        self.settings.change_setting.side_effect = change_replay_count
        self.invoke(self.command(TFCSettingKey.AUTOREPLAY_TIMES, '5'))

        self.settings.change_setting.assert_called_once_with(TFCSettingKey.AUTOREPLAY_TIMES,
                                                             '5', self.contact_list, self.group_list)
        self.assertEqual(self.queues.serial_replay_count.value, 5)
        self.assertEqual(self.messages, [(self.ts, "Changed setting 'autoreplay_times' to '5'.", {})])

    def test_serial_notification_settings_reconfigure_gateway_after_persistence(self) -> None:
        """Apply each notification threshold before refreshing gateway behavior."""
        self.gateway.configure_serial_notifications = Mock()
        keys = (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S,
                TFCSettingKey.DEAD_INTERFACE_PACKET_THLD)
        self.settings.key_list.extend(keys)

        def configure_notifications(settings: object) -> None:
            """Check that the persistent owner accepted the setting first."""
            self.settings.change_setting.assert_called_once()
            self.assertIs(settings, self.settings)
            self.assertEqual(self.messages, [])

        self.gateway.configure_serial_notifications.side_effect = configure_notifications
        for key in keys:
            with self.subTest(setting=key):
                self.settings.change_setting.reset_mock()
                self.gateway.configure_serial_notifications.reset_mock()
                self.messages.clear()
                self.invoke(self.command(key, '10'))

                self.settings.change_setting.assert_called_once_with(key, '10', self.contact_list, self.group_list)
                self.gateway.configure_serial_notifications.assert_called_once_with(self.settings)
                self.gateway.settings.change_setting.assert_not_called()
                self.assertEqual(self.messages, [(self.ts, f"Changed setting '{key}' to '10'.", {})])

    def test_interrupted_capacity_change_requires_restart_before_staging(self) -> None:
        """Stop Receiver if changing in-memory capacity is interrupted before staging."""
        interrupt = KeyboardInterrupt()
        self.settings.change_setting.side_effect = interrupt

        with self.assertRaisesRegex(RuntimeError, 'restart Receiver for database recovery') as raised:
            self.invoke(self.command(TFCSettingKey.MAX_NUMBER_OF_CONTACTS, '20'))

        self.assertIs(raised.exception.__cause__, interrupt)
        self.contact_list.begin_key_exchange.assert_not_called()
        self.settings.store_settings.assert_not_called()
        self.contact_list.store_contacts.assert_not_called()
        self.key_store.store_keys.assert_not_called()
        self.assertEqual(self.messages, [])

    def test_invalid_framing_encoding_and_unknown_key_have_no_effect(self) -> None:
        """Reject malformed authenticated payloads before any setting mutation."""
        commands = [SerializedCommand(RxCommand.CH_SETTING, b'one-field'),
                    SerializedCommand(RxCommand.CH_SETTING,
                                        b'a' + bytes(Separator.US_BYTE)
                                      + b'b' + bytes(Separator.US_BYTE)
                                      + b'c'),
                    SerializedCommand(RxCommand.CH_SETTING,
                                      b'key'
                                      + bytes(Separator.US_BYTE)
                                      + b'\xff')]

        for command in commands:
            with self.subTest(payload=command.command_bytes), self.assertRaisesRegex(SoftError, 'invalid setting data'):
                self.invoke(command)
        with self.assertRaisesRegex(SoftError, "Invalid setting 'unknown'"):
            self.invoke(self.command('unknown', 'value'))
        self.settings.change_setting.assert_not_called()
        self.gateway.settings.change_setting.assert_not_called()
        self.assertEqual(self.messages, [])


if __name__ == '__main__':
    unittest.main()
