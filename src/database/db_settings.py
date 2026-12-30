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

import math
import os
import time

from typing import Optional as O, Sequence, TYPE_CHECKING

from src.common.exceptions import CriticalError, SoftError
from src.common.statics import (
    Argon2Literals, DatabaseLiterals, DBName, FieldLength, FileReceptionMode, HashRatchet, PSK_MEMORY_COSTS,
    ProgramID, SettingLimitsBool, SettingLimitsFloat, SettingLimitsInt, TFCSettingKey,
)
from src.common.types_compound import (
    BoolSettingLimits,
    BoolSettingValue,
    FloatSettingLimits,
    FloatSettingValue,
    IntSettingLimits,
    IntSettingValue,
    StrTFCSettingValue,
    TFCSettingValue,
)
from src.common.types_custom import (
    BoolAllowContactRequests,
    BoolAskPasswordForLogAccess,
    BoolConfirmTMFiles,
    BoolDelMsgOnRequest,
    BoolLoadMessageLogAutomatically,
    BoolLogFileMasking,
    BoolLogMessages,
    BoolNewMessageNotifyPreview,
    BoolOskAnimate,
    BoolOskRandomize,
    BoolReplaceDB,
    BoolRespectWhisperMsg,
    BoolRespectSelfDestructMsg,
    BoolRequireActionAuthentication,
    BoolRequireResends,
    BoolShowNotifications,
    BoolTrafficMasking,
    FloatNewMessageNotifyDuration,
    FloatTMRandomDelay,
    FloatTMStaticDelay,
    IntArgon2MemoryCost,
    IntArgon2Parallelism,
    IntArgon2TimeCost,
    IntAutoLockTimeout,
    IntAutoreplayTimes,
    IntDeadInterfaceNotificationDelay,
    IntDeadInterfacePacketThreshold,
    IntHashRatchetMaxLimit,
    IntMaxDecompressSizeMB,
    IntMaxNumberOfContacts,
    IntMaxNumberOfGroupMembers,
    IntMaxNumberOfGroups,
    IntMaxNumberOfProfiles,
    IntMessageTextContrast,
    IntOskContrast,
    IntOskFontSize,
    IntOskShade,
    StrAccentColor,
    StrContactAddressVisibility,
    StrDoubleSpaceAction,
    StrGroupIDVisibility,
    StrProfileAddressVisibility,
)
from src.common.utils.conversion import round_up
from src.common.utils.encoding import (
    bool_to_bytes,
    bytes_to_bool,
    bytes_to_double,
    bytes_to_int,
    double_to_bytes,
    int_to_bytes,
    padded_bytes_to_str,
    str_to_padded_bytes,
)
from src.database.database import TFCEncryptedDatabase

if TYPE_CHECKING:
    from src.common.launch_args import LaunchArgumentsTCB
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_masterkey import MasterKey
    from src.database.rekeying import DatabaseRekeying


class Settings:
    """\
    Settings object stores user adjustable settings (excluding those
    related to serial interface) under an encrypted database.
    """

    HASH_RATCHET_LIMIT_MARKER: bytes = b'TFCS\x01'

    PSK_SETTING_KEYS = (
        TFCSettingKey.PSK_TIME_COST,
        TFCSettingKey.PSK_MEMORY_COST,
        TFCSettingKey.PSK_PARALLELISM,
    )

    # Settings exposed by Transmitter Program's modal, in display order.
    # Gateway-owned serial settings are intentionally defined in
    # ``db_settings_gateway.py`` and therefore do not appear here.
    MODAL_SETTING_KEYS = (
        # User Interface
        TFCSettingKey.MESSAGE_TEXT_CONTRAST,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION,
        TFCSettingKey.ACCENT_COLOR,
        TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN,
        TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN,
        TFCSettingKey.SHOW_GROUP_ID_IN,
        TFCSettingKey.CONFIRM_TM_FILES,
        TFCSettingKey.DOUBLE_SPACE_ACTION,
        TFCSettingKey.AUTO_LOCK_TIMEOUT,

        # Contacts
        TFCSettingKey.ALLOW_CONTACT_REQUESTS,
        TFCSettingKey.LOG_MESSAGES_BY_DEFAULT,
        TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY,
        TFCSettingKey.ACCEPT_FILES_BY_DEFAULT,
        TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW,
        TFCSettingKey.DEL_MSG_ON_REQUEST,
        TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT,
        TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT,

        # Pre-shared keys
        *PSK_SETTING_KEYS,

        # Access controls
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
        TFCSettingKey.AUTH_WIPE,
        TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING,
        TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION,
        TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS,
        TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW,
        TFCSettingKey.AUTH_CONTACT_NICKNAME,
        TFCSettingKey.AUTH_CONTACT_ACCOUNT,
        TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT,
        TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION,
        TFCSettingKey.AUTH_START_KEY_EXCHANGE,
        TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER,
        TFCSettingKey.AUTH_REMOVE_LOGS,
        TFCSettingKey.AUTH_BLOCK_CONTACT,
        TFCSettingKey.AUTH_REMOVE_CONTACT,
        TFCSettingKey.AUTH_GROUP_NAME,
        TFCSettingKey.AUTH_GROUP_MEMBERS,
        TFCSettingKey.AUTH_REMOVE_GROUP,

        # Traffic Masking
        TFCSettingKey.TM_STATIC_DELAY,
        TFCSettingKey.TM_RANDOM_DELAY,
        TFCSettingKey.LOG_FILE_MASKING,

        # Unidirectional Data Transfer (excluding Gateway settings)
        TFCSettingKey.HASH_RATCHET_MAX_LIMIT,
        TFCSettingKey.AUTOREPLAY_TIMES,
        TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S,
        TFCSettingKey.DEAD_INTERFACE_PACKET_THLD,
        TFCSettingKey.REQUIRE_RESENDS,

        # Files
        TFCSettingKey.MAX_DECOMPRESS_SIZE_MB,

        # Database padding
        TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
        TFCSettingKey.MAX_NUMBER_OF_GROUPS,
        TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
        TFCSettingKey.MAX_NUMBER_OF_PROFILES,
    )

    # Runtime settings that are intentionally absent from the current graphical modal.
    NON_MODAL_SETTING_KEYS = (
        TFCSettingKey.TRAFFIC_MASKING,
    )

    OSK_SETTING_KEYS = (
        TFCSettingKey.OSK_SHADE_OSK,
        TFCSettingKey.OSK_SHADE_KEYS,
        TFCSettingKey.OSK_SHADE_CURSOR,
        TFCSettingKey.OSK_CONTRAST_KEYS,
        TFCSettingKey.OSK_CONTRAST_CURSOR,
        TFCSettingKey.OSK_FONT_SIZE,
        TFCSettingKey.OSK_RANDOMIZE,
        TFCSettingKey.OSK_ANIMATE,
    )

    SETTING_KEYS = MODAL_SETTING_KEYS + NON_MODAL_SETTING_KEYS + OSK_SETTING_KEYS

    BASE_STORAGE_SETTING_KEYS = (
        TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
        TFCSettingKey.MAX_NUMBER_OF_GROUPS,
        TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
        TFCSettingKey.MAX_NUMBER_OF_PROFILES,
        TFCSettingKey.LOG_MESSAGES_BY_DEFAULT,
        TFCSettingKey.ACCEPT_FILES_BY_DEFAULT,
        TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT,
        TFCSettingKey.DEL_MSG_ON_REQUEST,
        TFCSettingKey.LOG_FILE_MASKING,
        TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
        TFCSettingKey.CONFIRM_TM_FILES,
        TFCSettingKey.TRAFFIC_MASKING,
        TFCSettingKey.TM_STATIC_DELAY,
        TFCSettingKey.TM_RANDOM_DELAY,
        TFCSettingKey.AUTOREPLAY_TIMES,
        TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S,
        TFCSettingKey.DEAD_INTERFACE_PACKET_THLD,
        TFCSettingKey.ALLOW_CONTACT_REQUESTS,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION,
        TFCSettingKey.MAX_DECOMPRESS_SIZE_MB,
        TFCSettingKey.MESSAGE_TEXT_CONTRAST,
        TFCSettingKey.ACCENT_COLOR,
        TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN,
        TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN,
        TFCSettingKey.SHOW_GROUP_ID_IN,
        TFCSettingKey.DOUBLE_SPACE_ACTION,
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
        TFCSettingKey.AUTH_CREATE_JOIN_GROUP,
        TFCSettingKey.AUTH_EDIT_MESSAGE,
        TFCSettingKey.AUTH_DELETE_MESSAGE,
        TFCSettingKey.AUTH_CREATE_PROFILE,
        TFCSettingKey.AUTH_PROFILE_SETTINGS,
        TFCSettingKey.AUTH_RELAY_SETTINGS,
        TFCSettingKey.AUTH_SEND_MESSAGE,
        TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY,
        TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING,
        TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION,
        TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS,
        TFCSettingKey.AUTH_CONTACT_NICKNAME,
        TFCSettingKey.AUTH_CONTACT_ACCOUNT,
        TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT,
        TFCSettingKey.AUTH_START_KEY_EXCHANGE,
        TFCSettingKey.AUTH_REMOVE_LOGS,
        TFCSettingKey.AUTH_BLOCK_CONTACT,
        TFCSettingKey.AUTH_REMOVE_CONTACT,
        TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION,
        TFCSettingKey.AUTH_WIPE,
        TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY,
        TFCSettingKey.AUTH_GROUP_NAME,
        TFCSettingKey.AUTH_GROUP_MEMBERS,
        TFCSettingKey.AUTH_REMOVE_GROUP,
        TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER,
        TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW,
        TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT,
        TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT,
        TFCSettingKey.AUTO_LOCK_TIMEOUT,
    )

    FILE_AUTH_SETTING_KEYS = (
        TFCSettingKey.AUTH_DECLASSIFY,
        TFCSettingKey.AUTH_PASSTHROUGH,
    )

    STORAGE_SETTING_KEYS = BASE_STORAGE_SETTING_KEYS + OSK_SETTING_KEYS + FILE_AUTH_SETTING_KEYS + (
        TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES,
    ) + PSK_SETTING_KEYS + (TFCSettingKey.HASH_RATCHET_MAX_LIMIT,)

    BOOL_SETTING_KEYS: frozenset[TFCSettingKey] = frozenset({
        TFCSettingKey.LOG_MESSAGES_BY_DEFAULT,
        TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT,
        TFCSettingKey.DEL_MSG_ON_REQUEST,
        TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT,
        TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT,
        TFCSettingKey.LOG_FILE_MASKING,
        TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
        TFCSettingKey.CONFIRM_TM_FILES,
        TFCSettingKey.TRAFFIC_MASKING,
        TFCSettingKey.REQUIRE_RESENDS,
        TFCSettingKey.ALLOW_CONTACT_REQUESTS,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW,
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
        TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY,
        TFCSettingKey.AUTH_GROUP_NAME,
        TFCSettingKey.AUTH_GROUP_MEMBERS,
        TFCSettingKey.AUTH_REMOVE_GROUP,
        TFCSettingKey.OSK_RANDOMIZE,
        TFCSettingKey.OSK_ANIMATE,
    })

    INT_SETTING_KEYS: frozenset[TFCSettingKey] = frozenset({
        TFCSettingKey.HASH_RATCHET_MAX_LIMIT,
        TFCSettingKey.PSK_TIME_COST,
        TFCSettingKey.PSK_MEMORY_COST,
        TFCSettingKey.PSK_PARALLELISM,
        TFCSettingKey.AUTO_LOCK_TIMEOUT,
        TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
        TFCSettingKey.MAX_NUMBER_OF_GROUPS,
        TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
        TFCSettingKey.MAX_NUMBER_OF_PROFILES,
        TFCSettingKey.AUTOREPLAY_TIMES,
        TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S,
        TFCSettingKey.DEAD_INTERFACE_PACKET_THLD,
        TFCSettingKey.MAX_DECOMPRESS_SIZE_MB,
        TFCSettingKey.MESSAGE_TEXT_CONTRAST,
        TFCSettingKey.OSK_SHADE_OSK,
        TFCSettingKey.OSK_SHADE_KEYS,
        TFCSettingKey.OSK_SHADE_CURSOR,
        TFCSettingKey.OSK_CONTRAST_KEYS,
        TFCSettingKey.OSK_CONTRAST_CURSOR,
        TFCSettingKey.OSK_FONT_SIZE,
    })

    FLOAT_SETTING_KEYS: frozenset[TFCSettingKey] = frozenset({
        TFCSettingKey.TM_STATIC_DELAY,
        TFCSettingKey.TM_RANDOM_DELAY,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION,
    })

    STR_SETTING_KEYS: frozenset[TFCSettingKey] = frozenset({
        TFCSettingKey.ACCENT_COLOR,
        TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN,
        TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN,
        TFCSettingKey.SHOW_GROUP_ID_IN,
        TFCSettingKey.DOUBLE_SPACE_ACTION,
    })

    PROFILE_ACCOUNT_VISIBILITY_VALUES      = frozenset({'nowhere', 'profile_list'})
    SECONDARY_IDENTIFIER_VISIBILITY_VALUES = frozenset({'nowhere', 'contact_list', 'conversation_window', 'both',})
    DOUBLE_SPACE_ACTION_VALUES             = frozenset({'nothing', 'deselect_contact', 'clear_ephemeral_log', 'lock', 'exit',})

    def __init__(self,
                 master_key       : 'MasterKey',
                 launch_arguments : 'LaunchArgumentsTCB'
                 ) -> None:
        """Create a new Settings object.

        The settings below are defaults, and are only to be altered from
        within the program itself. Changes made to the default settings
        are stored in the encrypted settings database, from which they
        are loaded when the program starts.
        """
        # ┌──────────────────┐
        # │ Default Settings │
        # └──────────────────┘

        # Shared settings
        self.max_number_of_group_members       = IntMaxNumberOfGroupMembers (300)
        self.max_number_of_groups              = IntMaxNumberOfGroups       (300)
        self.max_number_of_contacts            = IntMaxNumberOfContacts     (300)
        self.max_number_of_profiles            = IntMaxNumberOfProfiles     (300)
        self.log_messages_by_default           = BoolLogMessages            (False)
        self.accept_files_by_default           = FileReceptionMode.REJECT_AUTOMATICALLY
        self.show_notifications_by_default     = BoolShowNotifications      (True)
        self.log_file_masking                  = BoolLogFileMasking         (False)
        self.ask_password_for_log_access       = BoolAskPasswordForLogAccess(True)
        self.message_text_contrast             = IntMessageTextContrast     (87)
        self.accent_color                      = StrAccentColor             ('#15ad99')
        self.show_truncated_profile_address_in = StrProfileAddressVisibility('profile_list')
        self.show_truncated_address_in         = StrContactAddressVisibility('both')
        self.show_group_id_in                  = StrGroupIDVisibility       ('both')
        self.double_space_action               = StrDoubleSpaceAction       ('deselect_contact')
        self.auto_lock_timeout                 = IntAutoLockTimeout         (300)

        # Transmitter settings
        self.confirm_tm_files = BoolConfirmTMFiles             (True)
        self.traffic_masking  = BoolTrafficMasking             (False)
        self.tm_static_delay  = FloatTMStaticDelay             (2.0)
        self.tm_random_delay  = FloatTMRandomDelay             (2.0)
        self.require_resends  = BoolRequireResends             (False)
        self.autoreplay_times = IntAutoreplayTimes             (1)

        self.psk_time_cost   = IntArgon2TimeCost   (Argon2Literals.ARGON2_PSK_TIME_COST)
        self.psk_memory_cost = IntArgon2MemoryCost (Argon2Literals.ARGON2_PSK_MEMORY_COST)
        self.psk_parallelism = IntArgon2Parallelism(Argon2Literals.ARGON2_PSK_PARALLELISM)

        self.osk_shade_osk       = IntOskShade     (36)
        self.osk_shade_keys      = IntOskShade     (32)
        self.osk_shade_cursor    = IntOskShade     (28)
        self.osk_contrast_keys   = IntOskContrast  (9)
        self.osk_contrast_cursor = IntOskContrast  (19)
        self.osk_font_size       = IntOskFontSize  (20)
        self.osk_randomize       = BoolOskRandomize(False)
        self.osk_animate         = BoolOskAnimate  (True)

        self.dead_interface_notification_delay_s = IntDeadInterfaceNotificationDelay(600)
        self.dead_interface_packet_thld          = IntDeadInterfacePacketThreshold(10)

        self.auth_new_local_key             = BoolRequireActionAuthentication(True)
        self.auth_resend_relay_setup        = BoolRequireActionAuthentication(True)
        self.auth_migrate_profile           = BoolRequireActionAuthentication(True)
        self.auth_send_file                 = BoolRequireActionAuthentication(True)
        self.auth_share_contact             = BoolRequireActionAuthentication(True)
        self.auth_traffic_masking           = BoolRequireActionAuthentication(False)
        self.auth_delete_profile            = BoolRequireActionAuthentication(True)
        self.auth_profile_online            = BoolRequireActionAuthentication(True)
        self.auth_start_psk_import          = BoolRequireActionAuthentication(True)
        self.auth_classify                  = BoolRequireActionAuthentication(True)
        self.auth_declassify                = BoolRequireActionAuthentication(True)
        self.auth_passthrough               = BoolRequireActionAuthentication(True)
        self.auth_create_join_group         = BoolRequireActionAuthentication(True)
        self.auth_edit_message              = BoolRequireActionAuthentication(False)
        self.auth_delete_message            = BoolRequireActionAuthentication(True)
        self.auth_create_profile            = BoolRequireActionAuthentication(False)
        self.auth_profile_settings          = BoolRequireActionAuthentication(True)
        self.auth_relay_settings            = BoolRequireActionAuthentication(True)
        self.auth_send_message              = BoolRequireActionAuthentication(False)
        self.auth_view_scheduled_messages   = BoolRequireActionAuthentication(False)
        self.auth_clear_packet_history      = BoolRequireActionAuthentication(True)
        self.auth_contact_message_logging   = BoolRequireActionAuthentication(True)
        self.auth_contact_file_reception    = BoolRequireActionAuthentication(True)
        self.auth_contact_notifications     = BoolRequireActionAuthentication(True)
        self.auth_contact_message_preview   = BoolRequireActionAuthentication(True)
        self.auth_contact_nickname          = BoolRequireActionAuthentication(True)
        self.auth_contact_address           = BoolRequireActionAuthentication(True)
        self.auth_copy_contact_address      = BoolRequireActionAuthentication(True)
        self.auth_start_key_exchange        = BoolRequireActionAuthentication(True)
        self.auth_self_destruct_msg_timer   = BoolRequireActionAuthentication(True)
        self.auth_remove_logs               = BoolRequireActionAuthentication(True)
        self.auth_block_contact             = BoolRequireActionAuthentication(True)
        self.auth_remove_contact            = BoolRequireActionAuthentication(True)
        self.auth_contact_key_verification  = BoolRequireActionAuthentication(True)
        self.auth_wipe                      = BoolRequireActionAuthentication(True)
        self.load_message_log_automatically = BoolLoadMessageLogAutomatically(False)
        self.auth_group_name                = BoolRequireActionAuthentication(True)
        self.auth_group_members             = BoolRequireActionAuthentication(True)
        self.auth_remove_group              = BoolRequireActionAuthentication(True)

        # Initialize new contacts with the existing sender-request behavior.
        self.respect_self_destruct_msg_by_default = BoolRespectSelfDestructMsg(True)
        self.respect_whisper_msg_by_default       = BoolRespectWhisperMsg(True)

        # Relay Settings
        self.allow_contact_requests         = BoolAllowContactRequests(True)

        # Receiver settings
        self.hash_ratchet_max_limit      = IntHashRatchetMaxLimit      (HashRatchet.MAX_CATCHUP_OFFSET)
        self.del_msg_on_request          = BoolDelMsgOnRequest          (True)
        self.new_message_notify_preview  = BoolNewMessageNotifyPreview  (True)
        self.new_message_notify_duration = FloatNewMessageNotifyDuration(1.0)
        self.max_decompress_size_mb      = IntMaxDecompressSizeMB       (100)

        # ┌──────────────┐
        # │ Runtime Data │
        # └──────────────┘
        # Receiver output_loop controlled timer for timed screen-lock.
        self.last_user_activity = time.monotonic()

        self.master_key         = master_key
        self.program_id         = launch_arguments.program_id
        self.program_name       = launch_arguments.program_name
        self.local_testing_mode = launch_arguments.local_test
        self.qubes              = launch_arguments.qubes

        self.__database = TFCEncryptedDatabase(DBName.SETTINGS, master_key, self.program_id)

        modal_keys: tuple[TFCSettingKey, ...] = self.MODAL_SETTING_KEYS
        if self.program_id == ProgramID.RX:
            modal_keys = tuple(key for key in modal_keys
                               if  key not in self.FILE_AUTH_SETTING_KEYS
                               and key not in self.PSK_SETTING_KEYS
                               and key not in (TFCSettingKey.REQUIRE_RESENDS, TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES))

        setting_keys = self.SETTING_KEYS if self.program_id == ProgramID.TX else modal_keys + self.NON_MODAL_SETTING_KEYS

        self.key_list         = list(setting_keys)
        self.modal_key_list   = list(modal_keys)
        self.storage_key_list = list(self.storage_keys_for(self.program_id))
        self.defaults         = {key: self.get_setting_value(key) for key in self.key_list}

        if os.path.isfile(self.__database.path_to_db):
            self.load_settings()
        else:
            self.store_settings()

    @classmethod
    def storage_keys_for(cls, program_id: ProgramID) -> tuple[TFCSettingKey, ...]:
        """Return the storage layout for the owning program."""
        if program_id == ProgramID.TX:
            return cls.STORAGE_SETTING_KEYS
        return cls.BASE_STORAGE_SETTING_KEYS + (TFCSettingKey.HASH_RATCHET_MAX_LIMIT,)

    @property
    def db_prefix(self) -> str:
        """Return the db prefix."""
        return self.program_id

    @staticmethod
    def as_setting_key(key: str | TFCSettingKey) -> TFCSettingKey:
        """Return the setting key as a TFCSettingKey."""
        return key if isinstance(key, TFCSettingKey) else TFCSettingKey(key)

    def get_setting_value(self, key: str | TFCSettingKey) -> TFCSettingValue:
        """Return the current value of a setting."""
        match self.as_setting_key(key):
            case TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS:             return self.max_number_of_group_members
            case TFCSettingKey.MAX_NUMBER_OF_GROUPS:                    return self.max_number_of_groups
            case TFCSettingKey.MAX_NUMBER_OF_CONTACTS:                  return self.max_number_of_contacts
            case TFCSettingKey.MAX_NUMBER_OF_PROFILES:                  return self.max_number_of_profiles
            case TFCSettingKey.LOG_MESSAGES_BY_DEFAULT:                 return self.log_messages_by_default
            case TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:                 return self.accept_files_by_default
            case TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT:           return self.show_notifications_by_default
            case TFCSettingKey.DEL_MSG_ON_REQUEST:                      return self.del_msg_on_request
            case TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT:    return self.respect_self_destruct_msg_by_default
            case TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT:          return self.respect_whisper_msg_by_default
            case TFCSettingKey.LOG_FILE_MASKING:                        return self.log_file_masking
            case TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS:             return self.ask_password_for_log_access
            case TFCSettingKey.MESSAGE_TEXT_CONTRAST:                   return self.message_text_contrast
            case TFCSettingKey.ACCENT_COLOR:                            return self.accent_color
            case TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN:       return self.show_truncated_profile_address_in
            case TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN:               return self.show_truncated_address_in
            case TFCSettingKey.SHOW_GROUP_ID_IN:                        return self.show_group_id_in
            case TFCSettingKey.DOUBLE_SPACE_ACTION:                     return self.double_space_action
            case TFCSettingKey.AUTO_LOCK_TIMEOUT:                       return self.auto_lock_timeout
            case TFCSettingKey.PSK_TIME_COST:                           return self.psk_time_cost
            case TFCSettingKey.PSK_MEMORY_COST:                         return self.psk_memory_cost
            case TFCSettingKey.PSK_PARALLELISM:                         return self.psk_parallelism
            case TFCSettingKey.OSK_SHADE_OSK:                           return self.osk_shade_osk
            case TFCSettingKey.OSK_SHADE_KEYS:                          return self.osk_shade_keys
            case TFCSettingKey.OSK_SHADE_CURSOR:                        return self.osk_shade_cursor
            case TFCSettingKey.OSK_CONTRAST_KEYS:                       return self.osk_contrast_keys
            case TFCSettingKey.OSK_CONTRAST_CURSOR:                     return self.osk_contrast_cursor
            case TFCSettingKey.OSK_FONT_SIZE:                           return self.osk_font_size
            case TFCSettingKey.OSK_RANDOMIZE:                           return self.osk_randomize
            case TFCSettingKey.OSK_ANIMATE:                             return self.osk_animate
            case TFCSettingKey.CONFIRM_TM_FILES:                        return self.confirm_tm_files
            case TFCSettingKey.TRAFFIC_MASKING:                         return self.traffic_masking
            case TFCSettingKey.TM_STATIC_DELAY:                         return self.tm_static_delay
            case TFCSettingKey.TM_RANDOM_DELAY:                         return self.tm_random_delay
            case TFCSettingKey.REQUIRE_RESENDS:                         return self.require_resends
            case TFCSettingKey.HASH_RATCHET_MAX_LIMIT:                  return self.hash_ratchet_max_limit
            case TFCSettingKey.AUTOREPLAY_TIMES:                        return self.autoreplay_times
            case TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S:     return self.dead_interface_notification_delay_s
            case TFCSettingKey.DEAD_INTERFACE_PACKET_THLD:              return self.dead_interface_packet_thld
            case TFCSettingKey.ALLOW_CONTACT_REQUESTS:                  return self.allow_contact_requests
            case TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW:              return self.new_message_notify_preview
            case TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION:             return self.new_message_notify_duration
            case TFCSettingKey.MAX_DECOMPRESS_SIZE_MB:                  return self.max_decompress_size_mb
            case TFCSettingKey.AUTH_NEW_LOCAL_KEY:                      return self.auth_new_local_key
            case TFCSettingKey.AUTH_RESEND_RELAY_SETUP:                 return self.auth_resend_relay_setup
            case TFCSettingKey.AUTH_MIGRATE_PROFILE:                    return self.auth_migrate_profile
            case TFCSettingKey.AUTH_SEND_FILE:                          return self.auth_send_file
            case TFCSettingKey.AUTH_SHARE_CONTACT:                      return self.auth_share_contact
            case TFCSettingKey.AUTH_TRAFFIC_MASKING:                    return self.auth_traffic_masking
            case TFCSettingKey.AUTH_DELETE_PROFILE:                     return self.auth_delete_profile
            case TFCSettingKey.AUTH_PROFILE_ONLINE:                     return self.auth_profile_online
            case TFCSettingKey.AUTH_START_PSK_IMPORT:                   return self.auth_start_psk_import
            case TFCSettingKey.AUTH_CLASSIFY:                           return self.auth_classify
            case TFCSettingKey.AUTH_DECLASSIFY:                         return self.auth_declassify
            case TFCSettingKey.AUTH_PASSTHROUGH:                        return self.auth_passthrough
            case TFCSettingKey.AUTH_CREATE_JOIN_GROUP:                  return self.auth_create_join_group
            case TFCSettingKey.AUTH_EDIT_MESSAGE:                       return self.auth_edit_message
            case TFCSettingKey.AUTH_DELETE_MESSAGE:                     return self.auth_delete_message
            case TFCSettingKey.AUTH_CREATE_PROFILE:                     return self.auth_create_profile
            case TFCSettingKey.AUTH_PROFILE_SETTINGS:                   return self.auth_profile_settings
            case TFCSettingKey.AUTH_RELAY_SETTINGS:                     return self.auth_relay_settings
            case TFCSettingKey.AUTH_SEND_MESSAGE:                       return self.auth_send_message
            case TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES:            return self.auth_view_scheduled_messages
            case TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY:               return self.auth_clear_packet_history
            case TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING:            return self.auth_contact_message_logging
            case TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION:             return self.auth_contact_file_reception
            case TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS:              return self.auth_contact_notifications
            case TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW:            return self.auth_contact_message_preview
            case TFCSettingKey.AUTH_CONTACT_NICKNAME:                   return self.auth_contact_nickname
            case TFCSettingKey.AUTH_CONTACT_ACCOUNT:                    return self.auth_contact_address
            case TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT:               return self.auth_copy_contact_address
            case TFCSettingKey.AUTH_START_KEY_EXCHANGE:                 return self.auth_start_key_exchange
            case TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER:            return self.auth_self_destruct_msg_timer
            case TFCSettingKey.AUTH_REMOVE_LOGS:                        return self.auth_remove_logs
            case TFCSettingKey.AUTH_BLOCK_CONTACT:                      return self.auth_block_contact
            case TFCSettingKey.AUTH_REMOVE_CONTACT:                     return self.auth_remove_contact
            case TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION:           return self.auth_contact_key_verification
            case TFCSettingKey.AUTH_WIPE:                               return self.auth_wipe
            case TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY:          return self.load_message_log_automatically
            case TFCSettingKey.AUTH_GROUP_NAME:                         return self.auth_group_name
            case TFCSettingKey.AUTH_GROUP_MEMBERS:                      return self.auth_group_members
            case TFCSettingKey.AUTH_REMOVE_GROUP:                       return self.auth_remove_group
        raise RuntimeError(f'Unknown setting key {key}')

    def set_setting_value(self, key: str | TFCSettingKey, value: TFCSettingValue) -> None:
        """Set a setting value using its explicit typed storage."""
        setting_key = self.as_setting_key(key)

        if setting_key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
            if not isinstance(value, FileReceptionMode):
                raise TypeError('Expected a file reception mode.')
            self.accept_files_by_default = value
            return

        if setting_key in self.BOOL_SETTING_KEYS:
            self.set_bool_setting_value(setting_key, self.to_bool_setting_value(setting_key, bool(value)))
            return

        if setting_key in self.INT_SETTING_KEYS:
            self.set_int_setting_value(setting_key, self.to_int_setting_value(setting_key, int(value)))
            return

        if setting_key in self.FLOAT_SETTING_KEYS:
            self.set_float_setting_value(setting_key, self.to_float_setting_value(setting_key, float(value)))
            return

        if setting_key in self.STR_SETTING_KEYS:
            self.set_str_setting_value(setting_key, self.to_str_setting_value(setting_key, str(value)))
            return

        raise RuntimeError(f'Unknown setting key {key}')

    def set_bool_setting_value(self, key: TFCSettingKey, value: BoolSettingValue) -> None:
        """Store a boolean setting value."""
        match key:
            case TFCSettingKey.LOG_MESSAGES_BY_DEFAULT:              self.log_messages_by_default              = BoolLogMessages                (bool(value))
            case TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT:        self.show_notifications_by_default        = BoolShowNotifications          (bool(value))
            case TFCSettingKey.LOG_FILE_MASKING:                     self.log_file_masking                     = BoolLogFileMasking             (bool(value))
            case TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS:          self.ask_password_for_log_access          = BoolAskPasswordForLogAccess    (bool(value))
            case TFCSettingKey.CONFIRM_TM_FILES:                     self.confirm_tm_files                     = BoolConfirmTMFiles             (bool(value))
            case TFCSettingKey.TRAFFIC_MASKING:                      self.traffic_masking                      = BoolTrafficMasking             (bool(value))
            case TFCSettingKey.REQUIRE_RESENDS:                      self.require_resends                      = BoolRequireResends             (bool(value))
            case TFCSettingKey.ALLOW_CONTACT_REQUESTS:               self.allow_contact_requests               = BoolAllowContactRequests       (bool(value))
            case TFCSettingKey.DEL_MSG_ON_REQUEST:                   self.del_msg_on_request                   = BoolDelMsgOnRequest            (bool(value))
            case TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT: self.respect_self_destruct_msg_by_default = BoolRespectSelfDestructMsg     (bool(value))
            case TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT:       self.respect_whisper_msg_by_default       = BoolRespectWhisperMsg          (bool(value))
            case TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW:           self.new_message_notify_preview           = BoolNewMessageNotifyPreview    (bool(value))
            case TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY:       self.load_message_log_automatically       = BoolLoadMessageLogAutomatically(bool(value))
            case TFCSettingKey.OSK_RANDOMIZE:                        self.osk_randomize                        = BoolOskRandomize               (bool(value))
            case TFCSettingKey.OSK_ANIMATE:                          self.osk_animate                          = BoolOskAnimate                 (bool(value))
            case (TFCSettingKey.AUTH_NEW_LOCAL_KEY
                  | TFCSettingKey.AUTH_RESEND_RELAY_SETUP
                  | TFCSettingKey.AUTH_MIGRATE_PROFILE
                  | TFCSettingKey.AUTH_SEND_FILE
                  | TFCSettingKey.AUTH_SHARE_CONTACT
                  | TFCSettingKey.AUTH_TRAFFIC_MASKING
                  | TFCSettingKey.AUTH_DELETE_PROFILE
                  | TFCSettingKey.AUTH_PROFILE_ONLINE
                  | TFCSettingKey.AUTH_START_PSK_IMPORT
                  | TFCSettingKey.AUTH_CLASSIFY
                  | TFCSettingKey.AUTH_DECLASSIFY
                  | TFCSettingKey.AUTH_PASSTHROUGH
                  | TFCSettingKey.AUTH_CREATE_JOIN_GROUP
                  | TFCSettingKey.AUTH_EDIT_MESSAGE
                  | TFCSettingKey.AUTH_DELETE_MESSAGE
                  | TFCSettingKey.AUTH_CREATE_PROFILE
                  | TFCSettingKey.AUTH_PROFILE_SETTINGS
                  | TFCSettingKey.AUTH_RELAY_SETTINGS
                  | TFCSettingKey.AUTH_SEND_MESSAGE
                  | TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES
                  | TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY
                  | TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING
                  | TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION
                  | TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS
                  | TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW
                  | TFCSettingKey.AUTH_CONTACT_NICKNAME
                  | TFCSettingKey.AUTH_CONTACT_ACCOUNT
                  | TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT
                  | TFCSettingKey.AUTH_START_KEY_EXCHANGE
                  | TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER
                  | TFCSettingKey.AUTH_REMOVE_LOGS
                  | TFCSettingKey.AUTH_BLOCK_CONTACT
                  | TFCSettingKey.AUTH_REMOVE_CONTACT
                  | TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION
                  | TFCSettingKey.AUTH_WIPE
                  | TFCSettingKey.AUTH_GROUP_NAME
                  | TFCSettingKey.AUTH_GROUP_MEMBERS
                  | TFCSettingKey.AUTH_REMOVE_GROUP):         self._set_action_authentication(key, value)
            case _:                                           raise RuntimeError(f'Unknown bool setting key {key}')

    def _set_action_authentication(self, key: TFCSettingKey, value: BoolSettingValue) -> None:
        """Store one action-specific password policy."""
        typed_value = BoolRequireActionAuthentication(bool(value))
        match key:
            case TFCSettingKey.AUTH_NEW_LOCAL_KEY:            self.auth_new_local_key            = typed_value
            case TFCSettingKey.AUTH_RESEND_RELAY_SETUP:       self.auth_resend_relay_setup       = typed_value
            case TFCSettingKey.AUTH_MIGRATE_PROFILE:          self.auth_migrate_profile          = typed_value
            case TFCSettingKey.AUTH_SEND_FILE:                self.auth_send_file                = typed_value
            case TFCSettingKey.AUTH_SHARE_CONTACT:            self.auth_share_contact            = typed_value
            case TFCSettingKey.AUTH_TRAFFIC_MASKING:          self.auth_traffic_masking          = typed_value
            case TFCSettingKey.AUTH_DELETE_PROFILE:           self.auth_delete_profile           = typed_value
            case TFCSettingKey.AUTH_PROFILE_ONLINE:           self.auth_profile_online           = typed_value
            case TFCSettingKey.AUTH_START_PSK_IMPORT:         self.auth_start_psk_import         = typed_value
            case TFCSettingKey.AUTH_CLASSIFY:                 self.auth_classify                 = typed_value
            case TFCSettingKey.AUTH_DECLASSIFY:               self.auth_declassify               = typed_value
            case TFCSettingKey.AUTH_PASSTHROUGH:              self.auth_passthrough              = typed_value
            case TFCSettingKey.AUTH_CREATE_JOIN_GROUP:        self.auth_create_join_group        = typed_value
            case TFCSettingKey.AUTH_EDIT_MESSAGE:             self.auth_edit_message             = typed_value
            case TFCSettingKey.AUTH_DELETE_MESSAGE:           self.auth_delete_message           = typed_value
            case TFCSettingKey.AUTH_CREATE_PROFILE:           self.auth_create_profile           = typed_value
            case TFCSettingKey.AUTH_PROFILE_SETTINGS:         self.auth_profile_settings         = typed_value
            case TFCSettingKey.AUTH_RELAY_SETTINGS:           self.auth_relay_settings           = typed_value
            case TFCSettingKey.AUTH_SEND_MESSAGE:             self.auth_send_message             = typed_value
            case TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES:  self.auth_view_scheduled_messages  = typed_value
            case TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY:     self.auth_clear_packet_history     = typed_value
            case TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING:  self.auth_contact_message_logging  = typed_value
            case TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION:   self.auth_contact_file_reception   = typed_value
            case TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS:    self.auth_contact_notifications    = typed_value
            case TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW:  self.auth_contact_message_preview  = typed_value
            case TFCSettingKey.AUTH_CONTACT_NICKNAME:         self.auth_contact_nickname         = typed_value
            case TFCSettingKey.AUTH_CONTACT_ACCOUNT:          self.auth_contact_address          = typed_value
            case TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT:     self.auth_copy_contact_address     = typed_value
            case TFCSettingKey.AUTH_START_KEY_EXCHANGE:       self.auth_start_key_exchange       = typed_value
            case TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER:   self.auth_self_destruct_msg_timer = typed_value
            case TFCSettingKey.AUTH_REMOVE_LOGS:              self.auth_remove_logs              = typed_value
            case TFCSettingKey.AUTH_BLOCK_CONTACT:            self.auth_block_contact            = typed_value
            case TFCSettingKey.AUTH_REMOVE_CONTACT:           self.auth_remove_contact           = typed_value
            case TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION: self.auth_contact_key_verification = typed_value
            case TFCSettingKey.AUTH_WIPE:                     self.auth_wipe                     = typed_value
            case TFCSettingKey.AUTH_GROUP_NAME:               self.auth_group_name               = typed_value
            case TFCSettingKey.AUTH_GROUP_MEMBERS:            self.auth_group_members            = typed_value
            case TFCSettingKey.AUTH_REMOVE_GROUP:             self.auth_remove_group             = typed_value
            case _:                                           raise RuntimeError(f'Unknown action setting key {key}')

    def set_int_setting_value(self, key: TFCSettingKey, value: IntSettingValue) -> None:
        """Store an integer setting value."""
        match key:
            case TFCSettingKey.AUTO_LOCK_TIMEOUT:           self.auto_lock_timeout           = IntAutoLockTimeout        (int(value))
            case TFCSettingKey.PSK_TIME_COST:               self.psk_time_cost               = IntArgon2TimeCost         (int(value))
            case TFCSettingKey.PSK_MEMORY_COST:             self.psk_memory_cost             = IntArgon2MemoryCost       (int(value))
            case TFCSettingKey.PSK_PARALLELISM:             self.psk_parallelism             = IntArgon2Parallelism      (int(value))
            case TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS: self.max_number_of_group_members = IntMaxNumberOfGroupMembers(int(value))
            case TFCSettingKey.MAX_NUMBER_OF_GROUPS:        self.max_number_of_groups        = IntMaxNumberOfGroups      (int(value))
            case TFCSettingKey.MAX_NUMBER_OF_CONTACTS:      self.max_number_of_contacts      = IntMaxNumberOfContacts    (int(value))
            case TFCSettingKey.MAX_NUMBER_OF_PROFILES:      self.max_number_of_profiles      = IntMaxNumberOfProfiles    (int(value))
            case TFCSettingKey.MESSAGE_TEXT_CONTRAST:       self.message_text_contrast       = IntMessageTextContrast    (int(value))
            case TFCSettingKey.OSK_SHADE_OSK:               self.osk_shade_osk               = IntOskShade               (int(value))
            case TFCSettingKey.OSK_SHADE_KEYS:              self.osk_shade_keys              = IntOskShade               (int(value))
            case TFCSettingKey.OSK_SHADE_CURSOR:            self.osk_shade_cursor            = IntOskShade               (int(value))
            case TFCSettingKey.OSK_CONTRAST_KEYS:           self.osk_contrast_keys           = IntOskContrast            (int(value))
            case TFCSettingKey.OSK_CONTRAST_CURSOR:         self.osk_contrast_cursor         = IntOskContrast            (int(value))
            case TFCSettingKey.OSK_FONT_SIZE:               self.osk_font_size               = IntOskFontSize            (int(value))
            case TFCSettingKey.HASH_RATCHET_MAX_LIMIT:      self.hash_ratchet_max_limit      = IntHashRatchetMaxLimit    (int(value))
            case TFCSettingKey.AUTOREPLAY_TIMES:            self.autoreplay_times            = IntAutoreplayTimes        (int(value))
            case TFCSettingKey.MAX_DECOMPRESS_SIZE_MB:      self.max_decompress_size_mb      = IntMaxDecompressSizeMB    (int(value))
            case TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S:
                self.dead_interface_notification_delay_s = IntDeadInterfaceNotificationDelay(int(value))
            case TFCSettingKey.DEAD_INTERFACE_PACKET_THLD:
                self.dead_interface_packet_thld = IntDeadInterfacePacketThreshold(int(value))
            case _:                                         raise RuntimeError(f'Unknown int setting key {key}')

    def set_float_setting_value(self, key: TFCSettingKey, value: FloatSettingValue) -> None:
        """Store a float setting value."""
        match key:
            case TFCSettingKey.TM_STATIC_DELAY:             self.tm_static_delay             = FloatTMStaticDelay           (float(value))
            case TFCSettingKey.TM_RANDOM_DELAY:             self.tm_random_delay             = FloatTMRandomDelay           (float(value))
            case TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION: self.new_message_notify_duration = FloatNewMessageNotifyDuration(float(value))
            case _:                                         raise RuntimeError(f'Unknown float setting key {key}')

    def set_str_setting_value(self, key: TFCSettingKey, value: StrTFCSettingValue) -> None:
        """Store a validated string setting value."""
        self.validate_str_setting_value(key, value)
        match key:
            case TFCSettingKey.ACCENT_COLOR:                      self.accent_color                      = StrAccentColor(             str(value).lower())
            case TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN: self.show_truncated_profile_address_in = StrProfileAddressVisibility(str(value))
            case TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN:         self.show_truncated_address_in         = StrContactAddressVisibility(str(value))
            case TFCSettingKey.SHOW_GROUP_ID_IN:                  self.show_group_id_in                  = StrGroupIDVisibility(       str(value))
            case TFCSettingKey.DOUBLE_SPACE_ACTION:               self.double_space_action               = StrDoubleSpaceAction(       str(value))
            case _:raise RuntimeError(f'Unknown str setting key {key}')

    @staticmethod
    def parse_bool_value(value_str: str) -> bool:
        """Parse a boolean setting value."""
        try:
            return dict(true=True, false=False)[value_str.lower()]
        except KeyError as exc:
            raise SoftError(f"Error: Invalid setting value '{value_str}'.", clear_before=True) from exc

    @staticmethod
    def parse_int_value(value_str: str) -> int:
        """Parse an integer setting value."""
        try:
            return int(value_str)
        except ValueError as exc:
            raise SoftError(f"Error: Invalid setting value '{value_str}'.", clear_before=True) from exc

    @staticmethod
    def parse_float_value(value_str: str) -> float:
        """Parse a finite float setting value."""
        try:
            value = float(value_str)
        except ValueError as exc:
            raise SoftError(f"Error: Invalid setting value '{value_str}'.", clear_before=True) from exc

        if not math.isfinite(value):
            raise SoftError(f"Error: Invalid setting value '{value_str}'.", clear_before=True)

        return value

    @staticmethod
    def parse_str_value(value_str: str) -> str:
        """Return a string setting value for setting-specific validation."""
        return value_str.strip()

    @staticmethod
    def to_bool_setting_value(key: TFCSettingKey, value: bool) -> BoolSettingValue:
        """Convert a raw boolean to the setting-specific type."""
        match key:
            case TFCSettingKey.OSK_RANDOMIZE:                        return BoolOskRandomize(value)
            case TFCSettingKey.OSK_ANIMATE:                          return BoolOskAnimate  (value)
            case TFCSettingKey.LOG_MESSAGES_BY_DEFAULT:              return BoolLogMessages            (value)
            case TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT:        return BoolShowNotifications      (value)
            case TFCSettingKey.LOG_FILE_MASKING:                     return BoolLogFileMasking         (value)
            case TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS:          return BoolAskPasswordForLogAccess(value)
            case TFCSettingKey.CONFIRM_TM_FILES:                     return BoolConfirmTMFiles         (value)
            case TFCSettingKey.TRAFFIC_MASKING:                      return BoolTrafficMasking         (value)
            case TFCSettingKey.REQUIRE_RESENDS:                      return BoolRequireResends         (value)
            case TFCSettingKey.ALLOW_CONTACT_REQUESTS:               return BoolAllowContactRequests   (value)
            case TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW:           return BoolNewMessageNotifyPreview(value)
            case TFCSettingKey.DEL_MSG_ON_REQUEST:                   return BoolDelMsgOnRequest        (value)
            case TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT: return BoolRespectSelfDestructMsg(value)
            case TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT:       return BoolRespectWhisperMsg(value)
            case TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY:       return BoolLoadMessageLogAutomatically(value)
            case (TFCSettingKey.AUTH_NEW_LOCAL_KEY
                  | TFCSettingKey.AUTH_RESEND_RELAY_SETUP
                  | TFCSettingKey.AUTH_MIGRATE_PROFILE
                  | TFCSettingKey.AUTH_SEND_FILE
                  | TFCSettingKey.AUTH_SHARE_CONTACT
                  | TFCSettingKey.AUTH_TRAFFIC_MASKING
                  | TFCSettingKey.AUTH_DELETE_PROFILE
                  | TFCSettingKey.AUTH_PROFILE_ONLINE
                  | TFCSettingKey.AUTH_START_PSK_IMPORT
                  | TFCSettingKey.AUTH_CLASSIFY
                  | TFCSettingKey.AUTH_DECLASSIFY
                  | TFCSettingKey.AUTH_PASSTHROUGH
                  | TFCSettingKey.AUTH_CREATE_JOIN_GROUP
                  | TFCSettingKey.AUTH_EDIT_MESSAGE
                  | TFCSettingKey.AUTH_DELETE_MESSAGE
                  | TFCSettingKey.AUTH_CREATE_PROFILE
                  | TFCSettingKey.AUTH_PROFILE_SETTINGS
                  | TFCSettingKey.AUTH_RELAY_SETTINGS
                  | TFCSettingKey.AUTH_SEND_MESSAGE
                  | TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES
                  | TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY
                  | TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING
                  | TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION
                  | TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS
                  | TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW
                  | TFCSettingKey.AUTH_CONTACT_NICKNAME
                  | TFCSettingKey.AUTH_CONTACT_ACCOUNT
                  | TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT
                  | TFCSettingKey.AUTH_START_KEY_EXCHANGE
                  | TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER
                  | TFCSettingKey.AUTH_REMOVE_LOGS
                  | TFCSettingKey.AUTH_BLOCK_CONTACT
                  | TFCSettingKey.AUTH_REMOVE_CONTACT
                  | TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION
                  | TFCSettingKey.AUTH_WIPE
                  | TFCSettingKey.AUTH_GROUP_NAME
                  | TFCSettingKey.AUTH_GROUP_MEMBERS
                  | TFCSettingKey.AUTH_REMOVE_GROUP):         return BoolRequireActionAuthentication(value)
            case _:                                           raise RuntimeError(f'Unknown bool setting key {key}')

    @staticmethod
    def to_int_setting_value(key: TFCSettingKey, value: int) -> IntSettingValue:
        """Convert a raw integer to the setting-specific type."""
        match key:
            case TFCSettingKey.AUTO_LOCK_TIMEOUT:                   return IntAutoLockTimeout               (value)
            case TFCSettingKey.PSK_TIME_COST:                       return IntArgon2TimeCost                (value)
            case TFCSettingKey.PSK_MEMORY_COST:                     return IntArgon2MemoryCost              (value)
            case TFCSettingKey.PSK_PARALLELISM:                     return IntArgon2Parallelism             (value)
            case TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS:         return IntMaxNumberOfGroupMembers       (value)
            case TFCSettingKey.MAX_NUMBER_OF_GROUPS:                return IntMaxNumberOfGroups             (value)
            case TFCSettingKey.MAX_NUMBER_OF_CONTACTS:              return IntMaxNumberOfContacts           (value)
            case TFCSettingKey.MAX_NUMBER_OF_PROFILES:              return IntMaxNumberOfProfiles           (value)
            case TFCSettingKey.MESSAGE_TEXT_CONTRAST:               return IntMessageTextContrast           (value)
            case (TFCSettingKey.OSK_SHADE_OSK
                  | TFCSettingKey.OSK_SHADE_KEYS
                  | TFCSettingKey.OSK_SHADE_CURSOR):                return IntOskShade                      (value)
            case (TFCSettingKey.OSK_CONTRAST_KEYS
                 | TFCSettingKey.OSK_CONTRAST_CURSOR):              return IntOskContrast                   (value)
            case TFCSettingKey.OSK_FONT_SIZE:                       return IntOskFontSize                   (value)
            case TFCSettingKey.HASH_RATCHET_MAX_LIMIT:              return IntHashRatchetMaxLimit           (value)
            case TFCSettingKey.AUTOREPLAY_TIMES:                    return IntAutoreplayTimes               (value)
            case TFCSettingKey.MAX_DECOMPRESS_SIZE_MB:              return IntMaxDecompressSizeMB           (value)
            case TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S: return IntDeadInterfaceNotificationDelay(value)
            case TFCSettingKey.DEAD_INTERFACE_PACKET_THLD:          return IntDeadInterfacePacketThreshold  (value)
            case _:                                                 raise RuntimeError(f'Unknown int setting key {key}')

    @staticmethod
    def to_float_setting_value(key: TFCSettingKey, value: float) -> FloatSettingValue:
        """Convert a raw float to the setting-specific type."""
        match key:
            case TFCSettingKey.TM_STATIC_DELAY:             return FloatTMStaticDelay           (value)
            case TFCSettingKey.TM_RANDOM_DELAY:             return FloatTMRandomDelay           (value)
            case TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION: return FloatNewMessageNotifyDuration(value)
            case _:                                         raise RuntimeError(f'Unknown float setting key {key}')

    @staticmethod
    def to_str_setting_value(key: TFCSettingKey, value: str) -> StrTFCSettingValue:
        """Convert raw text to the setting-specific string type."""
        match key:
            case TFCSettingKey.ACCENT_COLOR:                      return StrAccentColor(value.lower())
            case TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN: return StrProfileAddressVisibility(value)
            case TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN:         return StrContactAddressVisibility(value)
            case TFCSettingKey.SHOW_GROUP_ID_IN:                  return StrGroupIDVisibility(value)
            case TFCSettingKey.DOUBLE_SPACE_ACTION:               return StrDoubleSpaceAction(value)
            case _:                                               raise RuntimeError(f'Unknown str setting key {key}')

    @staticmethod
    def get_bool_setting_limits() -> BoolSettingLimits:
        """Return the shared boolean setting bounds."""
        return SettingLimitsBool.MIN, SettingLimitsBool.MAX

    @staticmethod
    def get_int_setting_limits(key: TFCSettingKey) -> IntSettingLimits:
        """Return integer bounds for the specified setting."""
        match key:
            case TFCSettingKey.AUTO_LOCK_TIMEOUT:                   return SettingLimitsInt.AUTO_LOCK_TIMEOUT_MIN,             SettingLimitsInt.AUTO_LOCK_TIMEOUT_MAX
            case TFCSettingKey.PSK_TIME_COST:                       return SettingLimitsInt.PSK_TIME_COST_MIN,                 SettingLimitsInt.PSK_TIME_COST_MAX
            case TFCSettingKey.PSK_MEMORY_COST:                     return SettingLimitsInt.PSK_MEMORY_COST_MIN,               SettingLimitsInt.PSK_MEMORY_COST_MAX
            case TFCSettingKey.PSK_PARALLELISM:                     return SettingLimitsInt.PSK_PARALLELISM_MIN,               SettingLimitsInt.PSK_PARALLELISM_MAX
            case TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS:         return SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MIN,   SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX
            case TFCSettingKey.MAX_NUMBER_OF_GROUPS:                return SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MIN,          SettingLimitsInt.MAX_NUMBER_OF_GROUPS_MAX
            case TFCSettingKey.MAX_NUMBER_OF_CONTACTS:              return SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MIN,        SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX
            case TFCSettingKey.MAX_NUMBER_OF_PROFILES:              return SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MIN,        SettingLimitsInt.MAX_NUMBER_OF_PROFILES_MAX
            case TFCSettingKey.MESSAGE_TEXT_CONTRAST:               return SettingLimitsInt.MESSAGE_TEXT_CONTRAST_MIN,         SettingLimitsInt.MESSAGE_TEXT_CONTRAST_MAX
            case (TFCSettingKey.OSK_SHADE_OSK
                  | TFCSettingKey.OSK_SHADE_KEYS
                  | TFCSettingKey.OSK_SHADE_CURSOR):                return SettingLimitsInt.OSK_SHADE_MIN,                     SettingLimitsInt.OSK_SHADE_MAX
            case (TFCSettingKey.OSK_CONTRAST_KEYS
                  | TFCSettingKey.OSK_CONTRAST_CURSOR):             return SettingLimitsInt.OSK_CONTRAST_MIN,                  SettingLimitsInt.OSK_CONTRAST_MAX
            case TFCSettingKey.OSK_FONT_SIZE:                       return SettingLimitsInt.OSK_FONT_SIZE_MIN,                 SettingLimitsInt.OSK_FONT_SIZE_MAX
            case TFCSettingKey.HASH_RATCHET_MAX_LIMIT:              return SettingLimitsInt.HASH_RATCHET_MAX_LIMIT_MIN,        SettingLimitsInt.HASH_RATCHET_MAX_LIMIT_MAX
            case TFCSettingKey.AUTOREPLAY_TIMES:                    return SettingLimitsInt.AUTOREPLAY_TIMES_MIN,              SettingLimitsInt.AUTOREPLAY_TIMES_MAX
            case TFCSettingKey.MAX_DECOMPRESS_SIZE_MB:              return SettingLimitsInt.MAX_DECOMPRESS_SIZE_MB_MIN,        SettingLimitsInt.MAX_DECOMPRESS_SIZE_MB_MAX
            case TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S: return SettingLimitsInt.DEAD_INTERFACE_DELAY_MIN,          SettingLimitsInt.DEAD_INTERFACE_DELAY_MAX
            case TFCSettingKey.DEAD_INTERFACE_PACKET_THLD:          return SettingLimitsInt.DEAD_INTERFACE_THRESHOLD_MIN,      SettingLimitsInt.DEAD_INTERFACE_THRESHOLD_MAX
            case _:                                                 raise RuntimeError(f'Unknown int setting key {key}')

    @staticmethod
    def get_float_setting_limits(key: TFCSettingKey) -> FloatSettingLimits:
        """Return float bounds for the specified setting."""
        match key:
            case TFCSettingKey.TM_STATIC_DELAY:                     return SettingLimitsFloat.TM_STATIC_DELAY_MIN,             SettingLimitsFloat.TM_STATIC_DELAY_MAX
            case TFCSettingKey.TM_RANDOM_DELAY:                     return SettingLimitsFloat.TM_RANDOM_DELAY_MIN,             SettingLimitsFloat.TM_RANDOM_DELAY_MAX
            case TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION:         return SettingLimitsFloat.NEW_MESSAGE_NOTIFY_DURATION_MIN, SettingLimitsFloat.NEW_MESSAGE_NOTIFY_DURATION_MAX
            case _:                                                 raise RuntimeError(f'Unknown float setting key {key}')

    def _serialize_settings(self) -> bytes:
        """Serialize settings to constant-length plaintext."""
        return self._serialize_setting_keys(self.storage_key_list)

    def _serialize_setting_keys(self, keys: Sequence[str]) -> bytes:
        """Serialize ordered setting fields."""
        bytes_lst = []
        for key in keys:
            value = self.get_setting_value(key)
            if key == TFCSettingKey.HASH_RATCHET_MAX_LIMIT:
                bytes_lst.append(self.HASH_RATCHET_LIMIT_MARKER)

            if   isinstance(value, FileReceptionMode): bytes_lst.append(value.to_byte())
            elif isinstance(value, bool):              bytes_lst.append(bool_to_bytes      (value))
            elif isinstance(value, int):               bytes_lst.append(int_to_bytes       (value))
            elif isinstance(value, float):             bytes_lst.append(double_to_bytes    (value))
            elif isinstance(value, str):               bytes_lst.append(str_to_padded_bytes(value))
            else: raise CriticalError('Invalid attribute type in settings.')

        return b''.join(bytes_lst)

    def serialize(self) -> bytes:
        """Serialize settings for database storage."""
        return self._serialize_settings()

    def store_settings(self, replace: BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Store settings to an encrypted database.

        The plaintext in the encrypted database is a constant
        length bytestring regardless of stored setting values.
        """
        self.__database.store_database(self._serialize_settings(), replace)

    def invalid_setting(self,
                        key   : TFCSettingKey,
                        value : TFCSettingValue
                        ) -> None:
        """Reset an invalid persisted setting to its default value."""
        _ = value

        default_value = self.defaults[key]

        self.set_setting_value(key, default_value)

    def load_settings(self) -> None:
        """Load settings from the encrypted database."""
        pt_bytes = self.__database.load_database()
        if len(pt_bytes) != len(self._serialize_settings()):
            raise CriticalError('Invalid settings database length.')

        # Update settings based on plaintext byte string content.
        marker_length = len(self.HASH_RATCHET_LIMIT_MARKER)
        rewrite_db    = False
        for key in self.storage_key_list:
            setting_key = self.as_setting_key(key)
            if setting_key == TFCSettingKey.HASH_RATCHET_MAX_LIMIT:
                if not pt_bytes.startswith(self.HASH_RATCHET_LIMIT_MARKER):
                    raise CriticalError('Invalid hash ratchet limit in settings database.')
                pt_bytes = pt_bytes[marker_length:]

            if setting_key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
                try:
                    self.accept_files_by_default = FileReceptionMode(pt_bytes[0])
                except ValueError as exc:
                    raise CriticalError('Invalid default file reception mode in settings database.') from exc
                pt_bytes = pt_bytes[FieldLength.ENCODED_BYTE:]

            elif setting_key in self.BOOL_SETTING_KEYS:
                bool_value = self.to_bool_setting_value(setting_key, bytes_to_bool(pt_bytes[0]))
                pt_bytes   = pt_bytes[FieldLength.ENCODED_BOOLEAN:]
                try:
                    self.validate_bool_setting_value(bool_value)
                except SoftError:
                    self.invalid_setting(setting_key, bool_value)
                    rewrite_db = True
                else:
                    self.set_bool_setting_value(setting_key, bool_value)

            elif setting_key in self.INT_SETTING_KEYS:
                int_value = self.to_int_setting_value(setting_key, bytes_to_int(pt_bytes[:FieldLength.ENCODED_INTEGER]))
                pt_bytes  = pt_bytes[FieldLength.ENCODED_INTEGER:]
                try:
                    self.validate_int_setting_limit(setting_key, int_value)
                except SoftError:
                    self.invalid_setting(setting_key, int_value)
                    rewrite_db = True
                else:
                    self.set_int_setting_value(setting_key, int_value)

            elif setting_key in self.FLOAT_SETTING_KEYS:
                float_value = self.to_float_setting_value(setting_key, bytes_to_double(pt_bytes[:FieldLength.ENCODED_FLOAT]))
                pt_bytes    = pt_bytes[FieldLength.ENCODED_FLOAT:]
                try:
                    self.validate_float_setting_value(setting_key, float_value)
                except SoftError:
                    self.invalid_setting(setting_key, float_value)
                    rewrite_db = True
                else:
                    self.set_float_setting_value(setting_key, float_value)

            elif setting_key in self.STR_SETTING_KEYS:
                encoded_value = pt_bytes[:FieldLength.PADDED_UTF32_STR]
                pt_bytes      = pt_bytes[FieldLength.PADDED_UTF32_STR:]
                try:
                    str_value = self.to_str_setting_value(setting_key, padded_bytes_to_str(encoded_value))
                    self.validate_str_setting_value(setting_key, str_value)
                except (IndexError, SoftError, UnicodeError):
                    self.invalid_setting(setting_key, self.defaults[setting_key])
                    rewrite_db = True
                else:
                    self.set_str_setting_value(setting_key, str_value)

            else:
                raise CriticalError('Invalid data type in settings default values.')

        if pt_bytes:
            raise CriticalError('Invalid trailing data in settings database.')

        if rewrite_db:
            self.store_settings()

    def begin_contact_capacity_update(self, migration: 'DatabaseRekeying') -> None:
        """Stage settings writes beside the resized contact/key partitions."""
        self.__database.begin_contact_capacity_update(migration)

    def end_contact_capacity_update(self) -> None:
        """Restore ordinary settings writes after the capacity update has stopped."""
        self.__database.end_contact_capacity_update()

    def change_setting(self,
                       key          : str,  # Name of the setting
                       value_str    : str,  # Value of the setting
                       contact_list : 'ContactList',
                       group_list   : 'GroupList',
                       *,
                       store        : bool = True,
                       ) -> None:
        """Parse and update a setting, optionally deferring its coordinated write."""
        setting_key = self.as_setting_key(key)

        if (self.program_id == ProgramID.RX
                and setting_key in (TFCSettingKey.REQUIRE_RESENDS, *self.PSK_SETTING_KEYS)):
            raise SoftError(f"Error: Setting '{setting_key}' cannot be changed on Receiver.")

        if setting_key == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
            self.accept_files_by_default = self.parse_file_reception_mode(value_str)

        elif setting_key in self.BOOL_SETTING_KEYS:
            bool_value = self.to_bool_setting_value(setting_key, self.parse_bool_value(value_str))
            self.validate_bool_setting_value(bool_value)
            self.set_bool_setting_value(setting_key, bool_value)

        elif setting_key in self.INT_SETTING_KEYS:
            int_value = self.to_int_setting_value(setting_key, self.parse_int_value(value_str))
            self.validate_int_setting_value(setting_key, int_value, contact_list, group_list)
            self.set_int_setting_value(setting_key, int_value)

        elif setting_key in self.FLOAT_SETTING_KEYS:
            float_value = self.to_float_setting_value(setting_key, self.parse_float_value(value_str))
            self.validate_float_setting_value(setting_key, float_value)
            self.validate_traffic_masking_delay_change(setting_key)
            self.set_float_setting_value(setting_key, float_value)

        elif setting_key in self.STR_SETTING_KEYS:
            str_value = self.to_str_setting_value(setting_key, self.parse_str_value(value_str))
            self.validate_str_setting_value(setting_key, str_value)
            self.set_str_setting_value(setting_key, str_value)

        else:
            raise CriticalError('Invalid attribute type in settings.')

        if store:
            self.store_settings()

    @staticmethod
    def parse_file_reception_mode(value: str) -> FileReceptionMode:
        """Parse the selected file reception mode."""
        try:
            return FileReceptionMode(int(value))
        except ValueError as exc:
            raise SoftError('Error: Invalid file reception mode.') from exc

    @staticmethod
    def validate_bool_setting_value(value: BoolSettingValue) -> None:
        """Validate a parsed boolean setting value."""
        minimum, maximum = Settings.get_bool_setting_limits()
        if bool(value) not in (minimum.value, maximum.value):
            raise SoftError('Error: Invalid boolean setting value.', clear_before=True)

    @staticmethod
    def validate_int_setting_limit(key: TFCSettingKey, value: IntSettingValue) -> None:
        """Validate an integer setting against its bounds and allowed values."""
        minimum, maximum = Settings.get_int_setting_limits(key)
        numeric_value    = int(value)
        if numeric_value < minimum or numeric_value > maximum:
            raise SoftError((f"Error: Value for setting '{key}' must be between "
                             f'{minimum} and {maximum}.'), clear_before=True)
        if key == TFCSettingKey.PSK_MEMORY_COST and numeric_value not in PSK_MEMORY_COSTS:
            raise SoftError('Error: PSK memory cost must match a supported preset.',
                            clear_before=True)
        Settings.validate_database_limit(key, value)

    @staticmethod
    def validate_float_setting_value(key: TFCSettingKey, value: FloatSettingValue) -> None:
        """Validate a float setting against its configured bounds."""
        numeric_value = float(value)
        if not math.isfinite(numeric_value):
            raise SoftError(f"Error: Invalid value for setting '{key}'.", clear_before=True)

        minimum, maximum = Settings.get_float_setting_limits(key)
        if numeric_value < minimum.value or numeric_value > maximum.value:
            raise SoftError((f"Error: Value for setting '{key}' must be between "
                             f'{minimum.value} and {maximum.value}.'), clear_before=True)

    @classmethod
    def validate_str_setting_value(cls, key: TFCSettingKey, value: StrTFCSettingValue) -> None:
        """Validate a string setting against its finite value domain."""
        text = str(value)
        if key == TFCSettingKey.ACCENT_COLOR:
            if (len(text) != 7
                    or not text.startswith('#')
                    or any(character.lower() not in '0123456789abcdef' for character in text[1:])):
                raise SoftError('Error: Accent color must use #rrggbb hexadecimal format.', clear_before=True)
            return

        allowed_values = {
            TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN: cls.PROFILE_ACCOUNT_VISIBILITY_VALUES,
            TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN:         cls.SECONDARY_IDENTIFIER_VISIBILITY_VALUES,
            TFCSettingKey.SHOW_GROUP_ID_IN:                  cls.SECONDARY_IDENTIFIER_VISIBILITY_VALUES,
            TFCSettingKey.DOUBLE_SPACE_ACTION:               cls.DOUBLE_SPACE_ACTION_VALUES,
        }.get(key)
        if allowed_values is None:
            raise RuntimeError(f'Unknown str setting key {key}')
        if text not in allowed_values:
            raise SoftError(f"Error: Invalid value for setting '{key}'.", clear_before=True)

    @staticmethod
    def validate_int_setting_value(key          : TFCSettingKey,
                                   value        : IntSettingValue,
                                   contact_list : 'ContactList',
                                   group_list   : 'GroupList'
                                   ) -> None:
        """Evaluate integer settings that have further restrictions."""
        Settings.validate_int_setting_limit(           key, value)
        Settings.validate_max_number_of_group_members( key, value, group_list)
        Settings.validate_max_number_of_groups(        key, value, group_list)
        Settings.validate_max_number_of_contacts(      key, value, contact_list)

    @staticmethod
    def validate_database_limit(key: TFCSettingKey, value: IntSettingValue) -> None:
        """Require database capacities to use the configured padding step."""
        if (key in {TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
                    TFCSettingKey.MAX_NUMBER_OF_GROUPS,
                    TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
                    TFCSettingKey.MAX_NUMBER_OF_PROFILES}
                and int(value) % DatabaseLiterals.DB_PADDING_MULTIPLIER != 0):
            raise SoftError('Error: Database padding settings must be positive multiples of '
                            f'{DatabaseLiterals.DB_PADDING_MULTIPLIER}.', clear_before=True)

    @staticmethod
    def validate_max_number_of_group_members(key        : TFCSettingKey,
                                             value      : IntSettingValue,
                                             group_list : 'GroupList'
                                             ) -> None:
        """Validate setting value for maximum number of group members."""
        if key == TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS:
            min_size = round_up(group_list.size_of_largest_group(), DatabaseLiterals.DB_PADDING_MULTIPLIER)
            if int(value) < min_size:
                raise SoftError(f"Error: Can't set the max number of members lower than {min_size}.", clear_before=True)

    @staticmethod
    def validate_max_number_of_groups(key        : TFCSettingKey,
                                      value      : IntSettingValue,
                                      group_list : 'GroupList'
                                      ) -> None:
        """Validate setting value for maximum number of groups."""
        if key == TFCSettingKey.MAX_NUMBER_OF_GROUPS:
            min_size = round_up(group_list.size_of_largest_profile(), DatabaseLiterals.DB_PADDING_MULTIPLIER)
            if int(value) < min_size:
                raise SoftError(f"Error: Can't set the max number of groups lower than {min_size}.", clear_before=True)

    @staticmethod
    def validate_max_number_of_contacts(key          : TFCSettingKey,
                                        value        : IntSettingValue,
                                        contact_list : 'ContactList'
                                        ) -> None:
        """Validate setting value for maximum number of contacts."""
        if key == TFCSettingKey.MAX_NUMBER_OF_CONTACTS:
            min_size = round_up(contact_list.size_of_largest_profile(), DatabaseLiterals.DB_PADDING_MULTIPLIER)
            if int(value) < min_size:
                raise SoftError(f"Error: Can't set the max number of contacts lower than {min_size}.", clear_before=True)

    @staticmethod
    def validate_traffic_masking_delay_change(key: TFCSettingKey) -> None:
        """Warn about traffic masking delay changes."""
        if key not in {TFCSettingKey.TM_STATIC_DELAY, TFCSettingKey.TM_RANDOM_DELAY}:
            return

        return

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Rekey the database to a temporary file."""
        self.__database.rekey_to_temp_db(new_master_key, self.serialize(), migration_id=migration_id)

    def migrate_to_rekeyed_db(self) -> None:
        """Migrate to the rekeyed database."""
        self.__database.migrate_to_rekeyed_db()
