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

from dataclasses import dataclass
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, SoftError, ValidationError
from src.common.statics import (
    DatabaseLiterals, KexStatus, KeyDBMgmt, RelaySettingKey, RxCommand, Separator, TFCSettingKey, TrafficMaskingOmittedSettings
)
from src.common.types_compound import IntSettingValue
from src.common.types_custom import BoolRequireResends, StrSettingValue
from src.common.utils.conversion import round_up
from src.common.utils.encoding import bool_to_bytes
from src.common.utils.security import get_available_memory
from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, DatagramRelayRuntimeSettings
from src.datagrams.tx_rp.command.change_setting_accent_color import DatagramSetAccentColor
from src.database.db_settings import Settings
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility

if TYPE_CHECKING:
    from src.common.gateway.gateway import Gateway
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_masterkey import MasterKey
    from src.database.db_onion import OnionService


SETTING_DESCRIPTIONS = {
    TFCSettingKey.HASH_RATCHET_MAX_LIMIT               : 'Maximum number of ratchet steps Receiver performs without confirmation',
    TFCSettingKey.AUTO_LOCK_TIMEOUT                    : 'Seconds of inactivity before locking Transmitter and Receiver; 0 disables automatic locking',
    TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS          : 'Maximum number of members in a group',
    TFCSettingKey.MAX_NUMBER_OF_GROUPS                 : 'Maximum number of groups',
    TFCSettingKey.MAX_NUMBER_OF_CONTACTS               : 'Maximum number of contacts',
    TFCSettingKey.MAX_NUMBER_OF_PROFILES               : 'Maximum number of profiles',
    TFCSettingKey.LOG_MESSAGES_BY_DEFAULT              : 'Default logging setting for new contacts/groups',
    TFCSettingKey.ACCEPT_FILES_BY_DEFAULT              : 'Default file reception setting for new contacts',
    TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT        : 'Default unread counter setting for new contacts/groups',
    TFCSettingKey.LOG_FILE_MASKING                     : 'True hides real size of log file during traffic masking',
    TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS          : 'Require the master password before loading, exporting, or searching message logs',
    TFCSettingKey.MESSAGE_TEXT_CONTRAST                : 'Contrast for conversation messages and message input text',
    TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION          : 'Seconds that Receiver shows WHOIS results, message previews, and system alerts',
    TFCSettingKey.ACCENT_COLOR                         : 'Interface accent color in #rrggbb format',
    TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN    : 'Where the truncated profile address is shown',
    TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN            : 'Where truncated contact addresses are shown',
    TFCSettingKey.SHOW_GROUP_ID_IN                     : 'Where group identifiers are shown',
    TFCSettingKey.DOUBLE_SPACE_ACTION                  : 'Action performed for a two-space message',
    TFCSettingKey.CONFIRM_TM_FILES                     : 'True shows confirmation dialogue with traffic masking packet details',
    TFCSettingKey.TRAFFIC_MASKING                      : 'True enables traffic masking to hide metadata',
    TFCSettingKey.TM_STATIC_DELAY                      : 'The static delay between traffic masking packets',
    TFCSettingKey.TM_RANDOM_DELAY                      : 'Max random delay for traffic masking timing obfuscation',
    TFCSettingKey.REQUIRE_RESENDS                      : 'True makes Relay wait for missing Source packets; Receiver never waits',
    TFCSettingKey.AUTOREPLAY_TIMES                     : 'Number of times each sent packet is replayed automatically',
    TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S  : 'Seconds between reminders for the same failed interface',
    TFCSettingKey.DEAD_INTERFACE_PACKET_THLD           : 'Consecutive logical packets lost on an interface, including all automatic repeats',
    TFCSettingKey.ALLOW_CONTACT_REQUESTS               : 'When False, does not show TFC contact requests',
    TFCSettingKey.DEL_MSG_ON_REQUEST                   : 'Default behavior for new contacts',
    TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT : 'Default behavior for new contacts',
    TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT       : 'Default behavior for new contacts',
    TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW           : 'Default message preview setting for new contacts',
    TFCSettingKey.MAX_DECOMPRESS_SIZE_MB               : 'Max size Receiver accepts when decompressing file (in MB)',
    TFCSettingKey.PSK_TIME_COST                        : 'Number of Argon2id passes used to protect new PSK exports.',
    TFCSettingKey.PSK_MEMORY_COST                      : 'Memory cost (make sure contact has this amount of free RAM beforehand)',
    TFCSettingKey.PSK_PARALLELISM                      : 'Number of Argon2id lanes. Each lane needs at least 8 KiB of memory.',
    TFCSettingKey.SERIAL_BAUDRATE                      : 'The speed of serial interface in bauds per second. Higher values are faster but can increase transmission errors.',
    TFCSettingKey.SERIAL_ERROR_CORRECTION              : 'Number of byte errors Reed-Solomon can correct per codeword (1-127)',
    TFCSettingKey.AUTH_NEW_LOCAL_KEY                   : 'Require the master password before creating a new local key',
    TFCSettingKey.AUTH_RESEND_RELAY_SETUP              : 'Require the master password before resending Relay setup data',
    TFCSettingKey.AUTH_MIGRATE_PROFILE                 : 'Require the master password before migrating a profile',
    TFCSettingKey.AUTH_SEND_FILE                       : 'Require the master password before sending a file',
    TFCSettingKey.AUTH_SHARE_CONTACT                   : 'Require the master password before sharing a contact',
    TFCSettingKey.AUTH_TRAFFIC_MASKING                 : 'Require the master password before enabling or disabling traffic masking',
    TFCSettingKey.AUTH_DELETE_PROFILE                  : 'Require the master password before deleting a profile',
    TFCSettingKey.AUTH_PROFILE_ONLINE                  : 'Require the master password before manually bringing a profile online or offline',
    TFCSettingKey.AUTH_START_PSK_IMPORT                : 'Require the master password before starting or resending Receiver PSK import',
    TFCSettingKey.AUTH_CLASSIFY                        : 'Require the master password before authorizing a file import from Relay',
    TFCSettingKey.AUTH_DECLASSIFY                      : 'Require the master password before exporting a plaintext file to Relay',
    TFCSettingKey.AUTH_PASSTHROUGH                     : 'Require the master password before sending a file to Receiver',
    TFCSettingKey.AUTH_CREATE_JOIN_GROUP               : 'Require the master password before creating or joining a group',
    TFCSettingKey.AUTH_EDIT_MESSAGE                    : 'Require the master password before sending a message edit',
    TFCSettingKey.AUTH_DELETE_MESSAGE                  : 'Require the master password before deleting a sent message',
    TFCSettingKey.AUTH_CREATE_PROFILE                  : 'Require the master password before opening profile creation',
    TFCSettingKey.AUTH_PROFILE_SETTINGS                : 'Require the master password before saving profile settings',
    TFCSettingKey.AUTH_RELAY_SETTINGS                  : 'Require the master password before changing require resends, automatic replay count, or contact requests',
    TFCSettingKey.AUTH_SEND_MESSAGE                    : 'Require the master password before sending a message or Whisper',
    TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES         : 'Require the master password before viewing scheduled messages',
    TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY            : 'Require the master password before clearing packet history',
    TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING         : 'Require the master password before changing contact message logging',
    TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION          : 'Require the master password before changing contact file reception',
    TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS           : 'Require the master password before changing the unread counter',
    TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW         : 'Require the master password before changing contact or group message previews',
    TFCSettingKey.AUTH_CONTACT_NICKNAME                : 'Require the master password before changing a contact nickname',
    TFCSettingKey.AUTH_CONTACT_ACCOUNT                 : 'Require the master password before changing a contact address',
    TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT            : 'Require the master password before copying a contact address',
    TFCSettingKey.AUTH_START_KEY_EXCHANGE              : 'Require the master password before starting a contact key exchange',
    TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER         : 'Require the master password before changing contact message self-destruction',
    TFCSettingKey.AUTH_REMOVE_LOGS                     : 'Require the master password before removing contact logs',
    TFCSettingKey.AUTH_BLOCK_CONTACT                   : 'Require the master password before blocking or unblocking a contact',
    TFCSettingKey.AUTH_REMOVE_CONTACT                  : 'Require the master password before removing a contact',
    TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION        : 'Require the master password before changing key verification level',
    TFCSettingKey.AUTH_WIPE                            : 'Require the master password before wiping TFC data',
    TFCSettingKey.AUTH_GROUP_NAME                      : 'Require the master password before changing a group name',
    TFCSettingKey.AUTH_GROUP_MEMBERS                   : 'Require the master password before adding or removing group members',
    TFCSettingKey.AUTH_REMOVE_GROUP                    : 'Require the master password before removing a group',
    TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY       : 'Load stored messages when a conversation is selected',
    TFCSettingKey.OSK_SHADE_OSK                        : 'On-screen keyboard panel shade',
    TFCSettingKey.OSK_SHADE_KEYS                       : 'On-screen keyboard key shade',
    TFCSettingKey.OSK_SHADE_CURSOR                     : 'On-screen keyboard cursor shade',
    TFCSettingKey.OSK_CONTRAST_KEYS                    : 'On-screen keyboard key contrast',
    TFCSettingKey.OSK_CONTRAST_CURSOR                  : 'On-screen keyboard cursor outline contrast',
    TFCSettingKey.OSK_FONT_SIZE                        : 'On-screen keyboard font size in points',
    TFCSettingKey.OSK_RANDOMIZE                        : 'Randomize the on-screen keyboard layout',
    TFCSettingKey.OSK_ANIMATE                          : 'Show hover and press feedback on the on-screen keyboard',
}


SETTING_CATEGORIES = {
    TFCSettingKey.HASH_RATCHET_MAX_LIMIT               : 'Receiver',
    TFCSettingKey.AUTO_LOCK_TIMEOUT                    : 'Shared',
    TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS          : 'Database padding',
    TFCSettingKey.MAX_NUMBER_OF_GROUPS                 : 'Database padding',
    TFCSettingKey.MAX_NUMBER_OF_CONTACTS               : 'Database padding',
    TFCSettingKey.MAX_NUMBER_OF_PROFILES               : 'Database padding',
    TFCSettingKey.LOG_MESSAGES_BY_DEFAULT              : 'Shared',
    TFCSettingKey.ACCEPT_FILES_BY_DEFAULT              : 'Shared',
    TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT        : 'Shared',
    TFCSettingKey.LOG_FILE_MASKING                     : 'Shared',
    TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS          : 'Shared',
    TFCSettingKey.MESSAGE_TEXT_CONTRAST                : 'Shared',
    TFCSettingKey.ACCENT_COLOR                         : 'Transmitter',
    TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN    : 'Transmitter',
    TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN            : 'Transmitter',
    TFCSettingKey.SHOW_GROUP_ID_IN                     : 'Transmitter',
    TFCSettingKey.DOUBLE_SPACE_ACTION                  : 'Transmitter',
    TFCSettingKey.CONFIRM_TM_FILES                     : 'Transmitter',
    TFCSettingKey.TRAFFIC_MASKING                      : 'Transmitter',
    TFCSettingKey.TM_STATIC_DELAY                      : 'Transmitter',
    TFCSettingKey.TM_RANDOM_DELAY                      : 'Transmitter',
    TFCSettingKey.REQUIRE_RESENDS                      : 'Relay',
    TFCSettingKey.AUTOREPLAY_TIMES                     : 'Transmitter',
    TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S  : 'All programs',
    TFCSettingKey.DEAD_INTERFACE_PACKET_THLD           : 'All programs',
    TFCSettingKey.ALLOW_CONTACT_REQUESTS               : 'Relay',
    TFCSettingKey.DEL_MSG_ON_REQUEST                   : 'Receiver',
    TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT : 'Receiver',
    TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT       : 'Receiver',
    TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW           : 'Receiver',
    TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION          : 'Receiver',
    TFCSettingKey.MAX_DECOMPRESS_SIZE_MB               : 'Receiver',
    TFCSettingKey.PSK_TIME_COST                        : 'Transmitter',
    TFCSettingKey.PSK_MEMORY_COST                      : 'Transmitter',
    TFCSettingKey.PSK_PARALLELISM                      : 'Transmitter',
    TFCSettingKey.SERIAL_BAUDRATE                      : 'Serial',
    TFCSettingKey.SERIAL_ERROR_CORRECTION              : 'Serial',
    TFCSettingKey.AUTH_NEW_LOCAL_KEY                   : 'Transmitter',
    TFCSettingKey.AUTH_RESEND_RELAY_SETUP              : 'Transmitter',
    TFCSettingKey.AUTH_MIGRATE_PROFILE                 : 'Transmitter',
    TFCSettingKey.AUTH_SEND_FILE                       : 'Transmitter',
    TFCSettingKey.AUTH_SHARE_CONTACT                   : 'Transmitter',
    TFCSettingKey.AUTH_TRAFFIC_MASKING                 : 'Transmitter',
    TFCSettingKey.AUTH_DELETE_PROFILE                  : 'Transmitter',
    TFCSettingKey.AUTH_PROFILE_ONLINE                  : 'Transmitter',
    TFCSettingKey.AUTH_START_PSK_IMPORT                : 'Transmitter',
    TFCSettingKey.AUTH_CLASSIFY                        : 'Transmitter',
    TFCSettingKey.AUTH_DECLASSIFY                      : 'Transmitter',
    TFCSettingKey.AUTH_PASSTHROUGH                     : 'Transmitter',
    TFCSettingKey.AUTH_CREATE_JOIN_GROUP               : 'Transmitter',
    TFCSettingKey.AUTH_EDIT_MESSAGE                    : 'Transmitter',
    TFCSettingKey.AUTH_DELETE_MESSAGE                  : 'Transmitter',
    TFCSettingKey.AUTH_CREATE_PROFILE                  : 'Transmitter',
    TFCSettingKey.AUTH_PROFILE_SETTINGS                : 'Transmitter',
    TFCSettingKey.AUTH_RELAY_SETTINGS                  : 'Transmitter',
    TFCSettingKey.AUTH_SEND_MESSAGE                    : 'Transmitter',
    TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES         : 'Transmitter',
    TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY            : 'Transmitter',
    TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING         : 'Transmitter',
    TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION          : 'Transmitter',
    TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS           : 'Transmitter',
    TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW         : 'Transmitter',
    TFCSettingKey.AUTH_CONTACT_NICKNAME                : 'Transmitter',
    TFCSettingKey.AUTH_CONTACT_ACCOUNT                 : 'Transmitter',
    TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT            : 'Transmitter',
    TFCSettingKey.AUTH_START_KEY_EXCHANGE              : 'Transmitter',
    TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER         : 'Transmitter',
    TFCSettingKey.AUTH_REMOVE_LOGS                     : 'Transmitter',
    TFCSettingKey.AUTH_BLOCK_CONTACT                   : 'Transmitter',
    TFCSettingKey.AUTH_REMOVE_CONTACT                  : 'Transmitter',
    TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION        : 'Transmitter',
    TFCSettingKey.AUTH_WIPE                            : 'Transmitter',
    TFCSettingKey.AUTH_GROUP_NAME                      : 'Transmitter',
    TFCSettingKey.AUTH_GROUP_MEMBERS                   : 'Transmitter',
    TFCSettingKey.AUTH_REMOVE_GROUP                    : 'Transmitter',
    TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY       : 'Transmitter',
    **dict.fromkeys(Settings.OSK_SETTING_KEYS, 'Transmitter'),
}


TRANSMITTER_LOCAL_SETTING_KEYS = frozenset({
    *Settings.PSK_SETTING_KEYS,
    TFCSettingKey.CONFIRM_TM_FILES,
    TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
    TFCSettingKey.AUTH_NEW_LOCAL_KEY,
    TFCSettingKey.AUTH_RESEND_RELAY_SETUP,
    TFCSettingKey.AUTH_MIGRATE_PROFILE,
    TFCSettingKey.AUTH_SEND_FILE,
    TFCSettingKey.AUTH_SHARE_CONTACT,
    TFCSettingKey.AUTH_TRAFFIC_MASKING,
    TFCSettingKey.AUTH_DELETE_PROFILE,
    TFCSettingKey.AUTH_PROFILE_ONLINE,
    TFCSettingKey.AUTH_START_PSK_IMPORT,
    TFCSettingKey.AUTH_CLASSIFY,
    TFCSettingKey.AUTH_DECLASSIFY,
    TFCSettingKey.AUTH_PASSTHROUGH,
    TFCSettingKey.AUTH_CREATE_JOIN_GROUP,
    TFCSettingKey.AUTH_EDIT_MESSAGE,
    TFCSettingKey.AUTH_DELETE_MESSAGE,
    TFCSettingKey.AUTH_CREATE_PROFILE,
    TFCSettingKey.AUTH_PROFILE_SETTINGS,
    TFCSettingKey.AUTH_RELAY_SETTINGS,
    TFCSettingKey.AUTH_SEND_MESSAGE,
    TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES,
    TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY,
    TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING,
    TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION,
    TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS,
    TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW,
    TFCSettingKey.AUTH_CONTACT_NICKNAME,
    TFCSettingKey.AUTH_CONTACT_ACCOUNT,
    TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT,
    TFCSettingKey.AUTH_START_KEY_EXCHANGE,
    TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER,
    TFCSettingKey.AUTH_REMOVE_LOGS,
    TFCSettingKey.AUTH_BLOCK_CONTACT,
    TFCSettingKey.AUTH_REMOVE_CONTACT,
    TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION,
    TFCSettingKey.AUTH_WIPE,
    TFCSettingKey.AUTH_GROUP_NAME,
    TFCSettingKey.AUTH_GROUP_MEMBERS,
    TFCSettingKey.AUTH_REMOVE_GROUP,
    TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY,
    TFCSettingKey.ACCENT_COLOR,
    TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN,
    TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN,
    TFCSettingKey.SHOW_GROUP_ID_IN,
    TFCSettingKey.DOUBLE_SPACE_ACTION,
    *Settings.OSK_SETTING_KEYS,
})


@dataclass(frozen=True, slots=True)
class SystemSettingDisplay:
    """Validated setting state and metadata exposed to a presentation layer."""

    key         : str
    category    : str
    value       : bool | int | float | str
    default     : bool | int | float | str
    kind        : str
    description : str
    minimum     : O[int | float] = None
    maximum     : O[int | float] = None


class SettingsWindow(Protocol):
    """Conversation state needed to apply traffic-masking setting effects."""

    @property
    def traffic_masking_uid(self) -> O[bytes]:
        """Return the bound traffic-masking window identity."""

    @property
    def traffic_masking_name(self) -> str:
        """Return the trusted label for the bound conversation."""

    @property
    def traffic_masking_contacts(self) -> tuple[Contact, ...]:
        """Return the contact records for the masking destination."""

    @property
    def uid_bytes(self) -> bytes:
        """Return the currently selected profile-scoped window identity."""

    def bind_traffic_masking(self) -> None:
        """Bind traffic masking to the selected conversation."""

    def clear_traffic_masking_lock(self) -> None:
        """Release the globally selected traffic-masking conversation."""

    def deselect(self) -> None:
        """Deselect the active conversation."""


class SystemSettingsBackend:
    """Validate and save Transmitter settings and update the programs that use them."""

    settings      : 'Settings'
    gateway       : 'Gateway'
    queues        : 'TxQueue'
    contact_list  : 'ContactList'
    group_list    : 'GroupList'
    local_key_db  : 'LocalKeyDB'
    master_key    : 'MasterKey'
    onion_service : 'OnionService'
    window        : SettingsWindow

    _relay_setup_accent_color : str

    SETTING_DESCRIPTIONS = SETTING_DESCRIPTIONS
    SETTING_CATEGORIES   = SETTING_CATEGORIES

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Setting Snapshots and Changes                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def list_system_settings(self) -> list[SystemSettingDisplay]:
        """Return every setting exposed by the graphical settings editor."""
        displays = [self._standard_setting_display(TFCSettingKey(key))
                    for key in self.settings.modal_key_list]
        displays.append(self._gateway_setting_display(TFCSettingKey.SERIAL_BAUDRATE))
        displays.append(self._gateway_setting_display(TFCSettingKey.SERIAL_ERROR_CORRECTION))

        return displays

    def validate_system_setting_change(self, key: str, value: str) -> None:
        """Validate a proposed value and masking policy without changing any store."""
        setting_key = TFCSettingKey(key)
        self._validate_setting_change_during_traffic_masking(setting_key, value)

        if setting_key in self.gateway.settings.key_list:
            serial_value = self.gateway.settings.to_int_setting_value(
                setting_key, self.gateway.settings.parse_int_value(value))
            self.gateway.settings.validate_int_setting_value(setting_key, serial_value)
            return

        if setting_key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
            self.settings.parse_file_reception_mode(value)

        elif setting_key in self.settings.BOOL_SETTING_KEYS:
            bool_value = self.settings.to_bool_setting_value(setting_key, self.settings.parse_bool_value(value))
            self.settings.validate_bool_setting_value(bool_value)

        elif setting_key in self.settings.INT_SETTING_KEYS:
            int_value = self.settings.to_int_setting_value(setting_key, self.settings.parse_int_value(value))
            self._validate_int_setting_change(setting_key, int_value)

        elif setting_key in self.settings.FLOAT_SETTING_KEYS:
            float_value = self.settings.to_float_setting_value(setting_key, self.settings.parse_float_value(value))
            self.settings.validate_float_setting_value(setting_key, float_value)

        elif setting_key in self.settings.STR_SETTING_KEYS:
            str_value = self.settings.to_str_setting_value(setting_key, self.settings.parse_str_value(value))
            self.settings.validate_str_setting_value(setting_key, str_value)

        else:
            raise RuntimeError(f'Unknown setting key {setting_key}')

    def _validate_int_setting_change(self, key: TFCSettingKey, value: IntSettingValue) -> None:
        """Validate an integer setting against the Transmitter's stored data."""
        self.settings.validate_int_setting_value(key, value, self.contact_list, self.group_list)
        if key == TFCSettingKey.MAX_NUMBER_OF_PROFILES:
            min_size = round_up(len(self.onion_service.profiles), DatabaseLiterals.DB_PADDING_MULTIPLIER)
            if int(value) < min_size:
                raise SoftError(f"Error: Can't set the max number of profiles lower than {min_size}.", clear_before=True)

    def change_system_setting(self, key: str, value: str) -> SystemSettingDisplay:
        """Validate and save a setting from the UI, then send any required updates.

        Settings have different owners. Transmitter-only preferences stay local;
        shared and remotely owned settings are sent to Relay and Receiver as
        required. Traffic-masking activation preserves the security-sensitive
        ordering where Receiver receives the new value before sender queues switch
        modes.
        """
        setting_key   = TFCSettingKey(key)
        setting_value = StrSettingValue(value)

        self._validate_setting_change_during_traffic_masking(setting_key, value)
        check_setting_change_conditions(setting_key, self.settings, self.master_key)

        if setting_key == TFCSettingKey.TRAFFIC_MASKING:
            change_setting_value_on_receiver(setting_key, setting_value, self.queues, self.settings)

        self._change_setting_value_locally(setting_key, setting_value)
        if setting_key in (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, TFCSettingKey.DEAD_INTERFACE_PACKET_THLD):
            self.gateway.configure_serial_notifications(self.settings)

        if setting_key not in TRANSMITTER_LOCAL_SETTING_KEYS:
            change_setting_value_on_relay(setting_key, setting_value, self.queues, self.settings)

        if (setting_key not in (TFCSettingKey.TRAFFIC_MASKING, TFCSettingKey.REQUIRE_RESENDS)
                and setting_key not in TRANSMITTER_LOCAL_SETTING_KEYS):
            change_setting_value_on_receiver(setting_key, setting_value, self.queues, self.settings)

        apply_saved_setting(setting_key,
                            self.queues,
                            self.contact_list,
                            self.group_list,
                            self.settings,
                            self.window)

        if setting_key in self.gateway.settings.key_list:
            return self._gateway_setting_display(setting_key)
        return self._standard_setting_display(setting_key)

    def _validate_setting_change_during_traffic_masking(self,
                                                        setting_key : TFCSettingKey,
                                                        value       : str,
                                                        ) -> None:
        """Allow only local-safe changes and masking shutdown while masking."""
        if not self.settings.traffic_masking:
            return

        disabling_masking = (setting_key == TFCSettingKey.TRAFFIC_MASKING
                             and value.strip().lower() == 'false')
        safe_during_masking = (setting_key == TFCSettingKey.MESSAGE_TEXT_CONTRAST
                               or setting_key in TRANSMITTER_LOCAL_SETTING_KEYS)
        raise_if_traffic_masking(self.settings,
                                 only_if=not (disabling_masking or safe_during_masking))

    def _change_setting_value_locally(self, key: TFCSettingKey, value: StrSettingValue) -> None:
        """Validate and persist one setting without terminal input prompts."""
        if key in self.gateway.settings.key_list:
            self.gateway.settings.change_setting(key, value)
            return

        previous_value = self.settings.get_setting_value(key)

        if key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
            self.settings.set_setting_value(key, self.settings.parse_file_reception_mode(value))

        elif key in self.settings.BOOL_SETTING_KEYS:
            bool_value = self.settings.to_bool_setting_value(key, self.settings.parse_bool_value(value))
            self.settings.validate_bool_setting_value(bool_value)
            if key == TFCSettingKey.REQUIRE_RESENDS:
                self.gateway.settings.set_require_resends(BoolRequireResends(bool(bool_value)))
                self.settings.set_bool_setting_value(key, bool_value)
                return
            self.settings.set_bool_setting_value(key, bool_value)

        elif key in self.settings.INT_SETTING_KEYS:
            int_value = self.settings.to_int_setting_value(key, self.settings.parse_int_value(value))
            self._validate_int_setting_change(key, int_value)
            self.settings.set_int_setting_value(key, int_value)

        elif key in self.settings.FLOAT_SETTING_KEYS:
            float_value = self.settings.to_float_setting_value(key, self.settings.parse_float_value(value))
            self.settings.validate_float_setting_value(key, float_value)
            self.settings.set_float_setting_value(key, float_value)

        elif key in self.settings.STR_SETTING_KEYS:
            str_value = self.settings.to_str_setting_value(key, self.settings.parse_str_value(value))
            self.settings.validate_str_setting_value(key, str_value)
            self.settings.set_str_setting_value(key, str_value)

        else:
            raise RuntimeError(f'Unknown setting key {key}')

        try:
            self.settings.store_settings()
        except OSError:
            self.settings.set_setting_value(key, previous_value)
            raise

    def _standard_setting_display(self, key: TFCSettingKey) -> SystemSettingDisplay:
        """Build a presentation-neutral snapshot of one Transmitter setting."""
        value            = self.settings.get_setting_value(key)
        default          = self.settings.defaults[key]
        minimum, maximum = self._setting_limits(key)

        if key == TFCSettingKey.PSK_MEMORY_COST and maximum is not None:
            try:
                maximum = min(maximum, get_available_memory())
            except RuntimeError:
                maximum = 0

        return SystemSettingDisplay(key         = key,
                                    category    = SETTING_CATEGORIES[key],
                                    value       = value,
                                    default     = default,
                                    kind        = self._setting_kind(key),
                                    description = SETTING_DESCRIPTIONS[key],
                                    minimum     = minimum,
                                    maximum     = maximum)

    def _gateway_setting_display(self, key: TFCSettingKey) -> SystemSettingDisplay:
        """Build a presentation-neutral snapshot of one serial setting."""
        value            = int(self.gateway.settings.get_setting_value(key))
        default          = int(self.gateway.settings.defaults[key])
        minimum, maximum = self.gateway.settings.get_int_setting_limits(key)

        return SystemSettingDisplay(key         = key,
                                    category    = SETTING_CATEGORIES[key],
                                    value       = value,
                                    default     = default,
                                    kind        = 'int',
                                    description = SETTING_DESCRIPTIONS[key],
                                    minimum     = minimum,
                                    maximum     = maximum)

    def _setting_kind(self, key: TFCSettingKey) -> str:
        """Return the scalar kind required to edit one setting."""
        if key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
            return 'file_reception'
        if key in self.settings.BOOL_SETTING_KEYS:
            return 'bool'
        if key in self.settings.INT_SETTING_KEYS:
            return 'int'
        if key in self.settings.FLOAT_SETTING_KEYS:
            return 'float'
        if key in self.settings.STR_SETTING_KEYS:
            return 'str'
        raise RuntimeError(f'Unknown setting key {key}')

    def _setting_limits(self, key: TFCSettingKey) -> tuple[O[int | float], O[int | float]]:
        """Return optional numeric limits for one setting."""
        if key in self.settings.INT_SETTING_KEYS:
            int_minimum, int_maximum = self.settings.get_int_setting_limits(key)
            return int_minimum, int_maximum
        if key in self.settings.FLOAT_SETTING_KEYS:
            float_minimum, float_maximum = self.settings.get_float_setting_limits(key)
            return float_minimum.value, float_maximum.value
        return None, None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    Display Preference Command Delivery                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_accent_color(self, accent_color: str) -> None:
        """Queue an accent-color update to Receiver and Relay."""
        raise_if_traffic_masking(self.settings)
        datagram = DatagramSetAccentColor(accent_color)
        self._relay_setup_accent_color = datagram.accent_color

        # Preserve Receiver-before-Relay ordering in local-test GUI mode.
        if self.local_key_db.has_keyset:
            queue_command(self.settings,
                          self.queues,
                          SerializedCommand(RxCommand.SET_ACCENT_COLOR,
                                            datagram.accent_color.encode('ascii')))
        queue_relay_datagram(self.queues, datagram)

    def set_contact_address_scope(self, scope: str) -> None:
        """Queue the contact-account display scope to Receiver."""
        if not SecondaryIdentifierVisibility.is_valid(scope):
            raise SoftError('Invalid contact address display scope.', output=False)
        self._queue_receiver_display_scope(RxCommand.SET_CONTACT_ACCOUNT_SCOPE, scope)

    def set_profile_address_scope(self, scope: str) -> None:
        """Queue the profile-account display scope to Receiver."""
        if not ProfileAddressVisibility.is_valid(scope):
            raise SoftError('Invalid profile address display scope.', output=False)
        self._queue_receiver_display_scope(RxCommand.SET_PROFILE_ACCOUNT_SCOPE, scope)

    def set_group_id_scope(self, scope: str) -> None:
        """Queue the group-ID display scope to Receiver."""
        if not SecondaryIdentifierVisibility.is_valid(scope):
            raise SoftError('Invalid group ID display scope.', output=False)
        self._queue_receiver_display_scope(RxCommand.SET_GROUP_ID_SCOPE, scope)

    def _queue_receiver_display_scope(self, command: RxCommand, scope: str) -> None:
        """Queue one validated display scope when Receiver has a local key."""
        if self.local_key_db.has_keyset:
            self._queue_settings_command(SerializedCommand(command, scope.encode('ascii')))

    def _queue_settings_command(self, command: SerializedCommand) -> None:
        """Queue one Receiver command through the composed application boundary."""
        queue_command(self.settings, self.queues, command)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Traffic-Masking Setting                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_traffic_masking(self, recipient: str | GroupID, enabled: bool) -> SystemSettingDisplay:
        """Toggle traffic masking and bind its sender to a validated recipient."""
        window_contacts: O[list[Contact]] = None
        if enabled:
            if not self.local_key_db.has_keyset:
                raise RuntimeError('Complete Local Key setup before enabling traffic masking.')

            contacts = self._traffic_masking_window_contacts(recipient)
            self._validate_traffic_masking_contacts(contacts)
            window_contacts = contacts

        display = self.change_system_setting(TFCSettingKey.TRAFFIC_MASKING,
                                             'true' if enabled else 'false')
        if enabled:
            if window_contacts is None:
                raise RuntimeError('Traffic-masking contacts were not prepared.')
            self.queue_traffic_masking_recipient(recipient,
                                                 window_contacts = window_contacts,
                                                 queue_receiver  = True)

        return display

    def queue_traffic_masking_recipient(self,
                                        recipient       : str | GroupID,
                                        *,
                                        window_contacts : O[list[Contact]] = None,
                                        queue_receiver  : bool             = False,
                                        ) -> None:
        """Send the selected recipient list to the traffic-masking sender."""
        if not self.settings.traffic_masking:
            return

        if window_contacts is None:
            window_contacts = self._traffic_masking_window_contacts(recipient)
            self._validate_traffic_masking_contacts(window_contacts)

        requested_uid = self._traffic_masking_window_uid(recipient)
        if (self.window.traffic_masking_uid is not None
                and self.window.traffic_masking_uid != requested_uid):
            raise RuntimeError('Traffic masking is already bound to another conversation.')

        self._select_recipient(recipient, queue_receiver=False)
        self.window.bind_traffic_masking()
        self.queues.tm_recipient_list.put(window_contacts)
        if queue_receiver:
            queue_command(self.settings,
                          self.queues,
                          SerializedCommand(RxCommand.WIN_SELECT, self.window.uid_bytes))

    def _traffic_masking_recipient(self, recipient: str | GroupID) -> Contact | Group:
        """Resolve the destination while retaining explicit group identity."""
        if isinstance(recipient, GroupID):
            return self.group_list.get_group_by_id(recipient)
        try:
            return self.contact_list.get_contact_by_address_or_nick(recipient)
        except KeyError:
            return self.group_list.get_group_by_id(GroupID.from_string(recipient))

    def _traffic_masking_window_contacts(self, recipient: str | GroupID) -> list[Contact]:
        """Resolve and validate contacts for one traffic-masking destination."""
        target = self._traffic_masking_recipient(recipient)
        if isinstance(target, Group):
            window_contacts = list(target)
            if not window_contacts:
                raise RuntimeError('Add members to this group before enabling traffic masking.')
            return window_contacts

        if target.kex_status == KexStatus.PUB_KEY_PENDING:
            raise RuntimeError('Complete key exchange before enabling traffic masking.')
        return [target]

    def _traffic_masking_window_uid(self, recipient: str | GroupID) -> bytes:
        """Resolve a selector to its profile-scoped window identity."""
        target = self._traffic_masking_recipient(recipient)
        if isinstance(target, Group):
            return WindowUID.for_group(target).raw_bytes
        return WindowUID.for_contact(target).raw_bytes

    def traffic_masking_allows_recipient(self, recipient: str | GroupID) -> bool:
        """Return whether a selector resolves to the globally locked conversation."""
        if not self.settings.traffic_masking:
            return True
        if self.window.traffic_masking_uid is None:
            return False
        try:
            return self._traffic_masking_window_uid(recipient) == self.window.traffic_masking_uid
        except (KeyError, ValueError, ValidationError):
            return False

    @property
    def traffic_masking_target_name(self) -> str:
        """Return the trusted label for the global masking destination."""
        return self.window.traffic_masking_name

    @property
    def traffic_masking_target_uid(self) -> O[bytes]:
        """Return the profile-scoped global masking destination."""
        return self.window.traffic_masking_uid

    @property
    def traffic_masking_target_profile(self) -> O[str]:
        """Return the owning profile of the bound masking destination."""
        contacts = self.window.traffic_masking_contacts
        return contacts[0].profile_pub_key.public_bytes_raw.hex() if contacts else None

    def _require_traffic_masking_recipient(self, recipient: str | GroupID) -> None:
        """Reject output to a conversation outside the global masking lock."""
        if self.settings.traffic_masking and not self.traffic_masking_allows_recipient(recipient):
            raise RuntimeError('Traffic masking is locked to another conversation.')

    def _validate_traffic_masking_contacts(self, window_contacts: list[Contact]) -> None:
        """Ensure the masking sender has keys for every destination contact."""
        key_store = self._synchronized_key_store()
        missing_key_contacts = [contact.nick.value for contact in window_contacts
                                if not key_store.has_keyset(contact.onion_pub_key,
                                                           contact.profile_pub_key)]
        if missing_key_contacts:
            names = ', '.join(missing_key_contacts)
            raise RuntimeError(f'Complete key exchange before enabling traffic masking for {names}.')

    def _select_recipient(self,
                          recipient      : str | GroupID,
                          *,
                          queue_receiver : O[bool] = None,
                          ) -> None:
        """Select a contact or group through the composed Transmitter backend."""
        raise NotImplementedError

    def _synchronized_key_store(self) -> 'KeyStore':
        """Return the sender-ordered key-store view from the composed backend."""
        raise NotImplementedError


def check_setting_change_conditions(setting_key : TFCSettingKey,
                                    settings    : 'Settings',
                                    master_key  : 'MasterKey',
                                    ) -> None:
    """Enforce masking restrictions and authentication for protected settings."""
    if settings.traffic_masking and setting_key in TrafficMaskingOmittedSettings:
        raise SoftError("Error: Can't change this setting during traffic masking.", clear_before=True)

    if (setting_key == TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS
            and not master_key.authenticate_action()):
        raise SoftError('Error: No permission to change setting.', clear_before=True)


def change_setting_value_on_relay(setting_k : TFCSettingKey,
                                  setting_v : StrSettingValue,
                                  queues    : 'TxQueue',
                                  settings  : 'Settings',
                                  ) -> None:
    """Queue a Relay-owned setting update using its effective local value."""
    if setting_k not in RelaySettingKey:
        return

    if   setting_k == TFCSettingKey.ALLOW_CONTACT_REQUESTS: setting_v = StrSettingValue(bool_to_bytes(settings.allow_contact_requests).decode())
    elif setting_k == TFCSettingKey.REQUIRE_RESENDS:        setting_v = StrSettingValue(bool_to_bytes(settings.require_resends       ).decode())
    elif setting_k == TFCSettingKey.AUTOREPLAY_TIMES:       setting_v = StrSettingValue(str          (settings.autoreplay_times      )         )

    queue_relay_datagram(queues, DatagramRelayChangeSetting(setting_k, setting_v))


def change_setting_value_on_receiver(setting_k : TFCSettingKey,
                                     setting_v : StrSettingValue,
                                     queues    : 'TxQueue',
                                     settings  : 'Settings',
                                     ) -> None:
    """Queue one encrypted Receiver setting update."""
    if setting_k == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
        value_bytes = settings.accept_files_by_default.to_byte()
    else:
        value_bytes = setting_v.encode()

    serialized_fields = setting_k.encode() + Separator.US_BYTE + value_bytes
    queue_command(settings, queues, SerializedCommand(RxCommand.CH_SETTING, serialized_fields))


def apply_saved_setting(setting_k    : TFCSettingKey,
                        queues       : 'TxQueue',
                        contact_list : 'ContactList',
                        group_list   : 'GroupList',
                        settings     : 'Settings',
                        window       : SettingsWindow,
                        ) -> None:
    """Update local stores, workers, and the window for a saved setting."""
    if setting_k == TFCSettingKey.MAX_NUMBER_OF_CONTACTS:
        contact_list.store_contacts()
        queues.key_store_mgmt.put((KeyDBMgmt.UPDATE_ROW_COUNT, int(settings.max_number_of_contacts)))

    if setting_k in (TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                      TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS):
        group_list.store_groups()

    if setting_k == TFCSettingKey.TRAFFIC_MASKING:
        queues.sender_mode.put(settings.traffic_masking)
        queues.traffic_masking.put(settings.traffic_masking)
        if not settings.traffic_masking:
            window.clear_traffic_masking_lock()
        window.deselect()

    if setting_k == TFCSettingKey.REQUIRE_RESENDS:
        queues.sender_setting_update.put((TFCSettingKey.REQUIRE_RESENDS, settings.require_resends))
    if setting_k == TFCSettingKey.AUTOREPLAY_TIMES:
        queues.sender_setting_update.put((TFCSettingKey.AUTOREPLAY_TIMES, settings.autoreplay_times))
    if setting_k == TFCSettingKey.LOG_FILE_MASKING: queues.logfile_masking.put(settings.log_file_masking)


def enqueue_initial_relay_runtime_settings(settings : 'Settings',
                                           queues   : 'TxQueue',
                                           ) -> None:
    """Queue one atomic Relay replay-policy snapshot for session restoration."""
    queue_relay_datagram(queues,
                         DatagramRelayRuntimeSettings(settings.allow_contact_requests,
                                                      settings.require_resends,
                                                      settings.autoreplay_times))
