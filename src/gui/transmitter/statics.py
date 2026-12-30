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

import re

from pathlib import Path

from src.backend.transmitter.key_exchanges.key_trust_level import KEX_STATUS_DISPLAY_NAMES, PSK_TRUST_LEVEL_TO_KEX_STATUS, TrustLevel
from src.common.statics import CryptoVarLength, DataDir, KexStatus, TFCSettingKey, TxCommand
from src.gui.common.theme.colors import (
    TEXT_CAUTION,
    TEXT_NEW,
    TRUST_COMPROMISED,
    TRUST_FACE_TO_FACE,
    TRUST_LEVEL_2,
    TRUST_LEVEL_3,
    TRUST_LEVEL_4,
    TRUST_LEVEL_5,
    TRUST_LEVEL_6,
    TRUST_LEVEL_7,
    TRUST_LEVEL_8,
    TRUST_LEVEL_9,
    TRUST_TOFU,
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                  Navigation and Conversation Identifiers                  │
# └───────────────────────────────────────────────────────────────────────────┘

SYSTEM_LOG_ACCOUNT              = '__system_log__'
SYSTEM_LOG_TITLE                = 'System Log'
ADD_CONTACT_PLACEHOLDER_ACCOUNT = '__add_contact_placeholder__'
ADD_CONTACT_PLACEHOLDER_TITLE   = 'New address'
PSK_IMPORT_PENDING_PLACEHOLDER  = 'Import PSK from contact first'
BLOCKED_CONTACT_PLACEHOLDER     = 'Contact is currently blocked, no messages can be sent.'
GROUP_SELECTOR_PREFIX           = '__group__:'
TM_CANCEL_LINK_PREFIX           = 'tfc-tm-cancel:'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Composer Behavior                             │
# └───────────────────────────────────────────────────────────────────────────┘

DOUBLE_SPACE_ACTION_NOTHING          = 'nothing'
DOUBLE_SPACE_ACTION_DESELECT_CONTACT = 'deselect_contact'
DOUBLE_SPACE_ACTION_CLEAR_LOG        = 'clear_ephemeral_log'
DOUBLE_SPACE_ACTION_LOCK             = 'lock'
DOUBLE_SPACE_ACTION_EXIT             = 'exit'

DOUBLE_SPACE_ACTION_OPTIONS = (
    ('Does nothing',                              DOUBLE_SPACE_ACTION_NOTHING),
    ('Deselects contact window',                  DOUBLE_SPACE_ACTION_DESELECT_CONTACT),
    ('Clears ephemeral chat history for contact', DOUBLE_SPACE_ACTION_CLEAR_LOG),
    ('Locks TFC on Transmitter/Receiver',         DOUBLE_SPACE_ACTION_LOCK),
    ('Exits TFC on all three computers',          DOUBLE_SPACE_ACTION_EXIT),
)
DOUBLE_SPACE_ACTION_VALUES = frozenset(value for _label, value in DOUBLE_SPACE_ACTION_OPTIONS)

COMPOSER_COMMAND_IDENTIFIERS = (
    TxCommand.ABOUT,
    TxCommand.CLEAR,
    TxCommand.CMD,
    TxCommand.CONNECT,
    TxCommand.EXIT,
    TxCommand.EXPORT,
    'file',
    TxCommand.HISTORY,
    TxCommand.LOCALKEY,
    TxCommand.MSG,
    TxCommand.NICK,
    TxCommand.RESET,
    TxCommand.SETTINGS,
    TxCommand.VERIFY,
    TxCommand.RM,
    TxCommand.RMLOGS,
    TxCommand.WHISPER,
    TxCommand.WIPE,
)
COMPOSER_COMMANDS_WITH_ARGUMENT_SPACE = frozenset((
    TxCommand.MSG,
    TxCommand.NICK,
    TxCommand.RM,
    TxCommand.RMLOGS,
    TxCommand.WHISPER,
))

SEND_BUTTON_FLASH_MS = 120
CLICK_FLASH_MS       = 120


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Settings Metadata                             │
# └───────────────────────────────────────────────────────────────────────────┘

GUI_SETTING_SHOW_TRUNCATED_ACCOUNTS        = '__gui_show_truncated_addresses__'
GUI_SETTING_SHOW_TRUNCATED_PROFILE_ACCOUNT = '__gui_show_truncated_profile_address__'
GUI_SETTING_SHOW_GROUP_ID                  = '__gui_show_group_id__'
GUI_SETTING_DOUBLE_SPACE_ACTION            = '__gui_double_space_action__'
GUI_SETTING_ACCENT_COLOR                   = '__gui_accent_color__'

# Dedicated controls still use GUI sentinel keys, but each value is owned by
# the corresponding encrypted Settings field after authentication.
GUI_SETTING_BACKEND_KEYS = {
    GUI_SETTING_ACCENT_COLOR                   : TFCSettingKey.ACCENT_COLOR,
    GUI_SETTING_SHOW_TRUNCATED_PROFILE_ACCOUNT : TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN,
    GUI_SETTING_SHOW_TRUNCATED_ACCOUNTS        : TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN,
    GUI_SETTING_SHOW_GROUP_ID                  : TFCSettingKey.SHOW_GROUP_ID_IN,
    GUI_SETTING_DOUBLE_SPACE_ACTION            : TFCSettingKey.DOUBLE_SPACE_ACTION,
}

DATABASE_PADDING_GROUP   = 'Database padding'
ACCESS_CONTROLS_GROUP    = 'Access controls'
DATABASE_PADDING_WARNING = (
    'Changing the database sizes can make your files stand out from other TFC users. '
    'Only change these if you have larger groups or more groups or contacts.'
)

SETTING_LABELS = {
    TFCSettingKey.AUTO_LOCK_TIMEOUT                    : 'Auto-lock timeout (seconds, 0 = off)',
    TFCSettingKey.MESSAGE_TEXT_CONTRAST                : 'Message contrast',
    TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION          : 'Notification duration (seconds)',
    TFCSettingKey.ACCENT_COLOR                         : 'Accent color',
    TFCSettingKey.SHOW_TRUNCATED_PROFILE_ACCOUNT_IN    : 'Show truncated profile address in',
    TFCSettingKey.SHOW_TRUNCATED_ACCOUNT_IN            : 'Show truncated contact addresses in',
    TFCSettingKey.SHOW_GROUP_ID_IN                     : 'Show group ID in',
    TFCSettingKey.DOUBLE_SPACE_ACTION                  : 'Double space...',
    TFCSettingKey.CONFIRM_TM_FILES                     : 'Confirm traffic-masked files',
    TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS          : 'Load/export/search chat history',
    TFCSettingKey.ALLOW_CONTACT_REQUESTS               : 'Allow contact requests',
    TFCSettingKey.LOG_MESSAGES_BY_DEFAULT              : 'Log messages by default',
    TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY       : 'Load message log automatically',
    TFCSettingKey.ACCEPT_FILES_BY_DEFAULT              : 'Default file reception',
    TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT        : 'Show unread counter by default',
    TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW           : 'Show message previews by default',
    TFCSettingKey.DEL_MSG_ON_REQUEST                   : 'Respect message deletion requests by default',
    TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT : 'Respect self-destructing messages by default',
    TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT       : 'Respect whisper-message no-log by default',
    TFCSettingKey.TM_STATIC_DELAY                      : 'Traffic masking static delay',
    TFCSettingKey.TM_RANDOM_DELAY                      : 'Traffic masking random delay',
    TFCSettingKey.LOG_FILE_MASKING                     : 'Mask log file size',
    TFCSettingKey.SERIAL_BAUDRATE                      : 'Serial baud rate',
    TFCSettingKey.SERIAL_ERROR_CORRECTION              : 'Serial error correction',
    TFCSettingKey.AUTOREPLAY_TIMES                     : 'Automatic replay count',
    TFCSettingKey.HASH_RATCHET_MAX_LIMIT               : 'Hash ratchet catch-up limit',
    TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S  : 'Interface warning interval (seconds)',
    TFCSettingKey.DEAD_INTERFACE_PACKET_THLD           : 'Interface failed-packet threshold',
    TFCSettingKey.REQUIRE_RESENDS                      : 'Require resends',
    TFCSettingKey.MAX_DECOMPRESS_SIZE_MB               : 'Maximum decompressed file size',
    TFCSettingKey.PSK_TIME_COST                        : 'PSK time cost',
    TFCSettingKey.PSK_MEMORY_COST                      : 'PSK memory cost',
    TFCSettingKey.PSK_PARALLELISM                      : 'PSK parallelism',
    TFCSettingKey.MAX_NUMBER_OF_CONTACTS               : 'Maximum contacts',
    TFCSettingKey.MAX_NUMBER_OF_GROUPS                 : 'Maximum groups',
    TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS          : 'Maximum members per group',
    TFCSettingKey.MAX_NUMBER_OF_PROFILES               : 'Maximum profiles',
    TFCSettingKey.AUTH_NEW_LOCAL_KEY                   : 'New local key',
    TFCSettingKey.AUTH_RESEND_RELAY_SETUP              : 'Resend Relay setup data',
    TFCSettingKey.AUTH_MIGRATE_PROFILE                 : 'Migrate profile',
    TFCSettingKey.AUTH_SEND_FILE                       : 'Send file',
    TFCSettingKey.AUTH_SHARE_CONTACT                   : 'Share contact',
    TFCSettingKey.AUTH_TRAFFIC_MASKING                 : 'Change traffic masking',
    TFCSettingKey.AUTH_DELETE_PROFILE                  : 'Delete profile',
    TFCSettingKey.AUTH_PROFILE_ONLINE                  : 'Bring profile online/offline',
    TFCSettingKey.AUTH_START_PSK_IMPORT                : 'Start PSK import',
    TFCSettingKey.AUTH_CLASSIFY                        : 'Classify',
    TFCSettingKey.AUTH_DECLASSIFY                      : 'Declassify',
    TFCSettingKey.AUTH_PASSTHROUGH                     : 'Passthrough',
    TFCSettingKey.AUTH_CREATE_JOIN_GROUP               : 'Create/join group',
    TFCSettingKey.AUTH_EDIT_MESSAGE                    : 'Edit message',
    TFCSettingKey.AUTH_DELETE_MESSAGE                  : 'Delete message',
    TFCSettingKey.AUTH_CREATE_PROFILE                  : 'Create profile',
    TFCSettingKey.AUTH_PROFILE_SETTINGS                : 'Save profile settings',
    TFCSettingKey.AUTH_RELAY_SETTINGS                  : 'Change Relay settings',
    TFCSettingKey.AUTH_SEND_MESSAGE                    : 'Send message',
    TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES         : 'View scheduled messages',
    TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY            : 'Clear packet history',
    TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING         : 'Change message logging',
    TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION          : 'Change file reception',
    TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS           : 'Change unread messages counter',
    TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW         : 'Change message preview',
    TFCSettingKey.AUTH_CONTACT_NICKNAME                : 'Change nickname',
    TFCSettingKey.AUTH_CONTACT_ACCOUNT                 : 'Change address',
    TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT            : "Copy contact's address",
    TFCSettingKey.AUTH_START_KEY_EXCHANGE              : 'Start new key exchange',
    TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER         : 'Change self-destructing messages',
    TFCSettingKey.AUTH_REMOVE_LOGS                     : 'Remove logs',
    TFCSettingKey.AUTH_BLOCK_CONTACT                   : 'Block contact',
    TFCSettingKey.AUTH_REMOVE_CONTACT                  : 'Delete contact',
    TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION        : 'Change key verification level',
    TFCSettingKey.AUTH_WIPE                            : 'Wipe TFC data',
    TFCSettingKey.AUTH_GROUP_NAME                      : 'Change group name',
    TFCSettingKey.AUTH_GROUP_MEMBERS                   : 'Add or remove members',
    TFCSettingKey.AUTH_REMOVE_GROUP                    : 'Delete group',
    GUI_SETTING_DOUBLE_SPACE_ACTION                    : 'Double space...',
}

SETTINGS_GROUPS: tuple[tuple[str, tuple[TFCSettingKey | str, ...]], ...] = (
    ('User Interface', (
        TFCSettingKey.AUTO_LOCK_TIMEOUT,
        TFCSettingKey.MESSAGE_TEXT_CONTRAST,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_DURATION,
        GUI_SETTING_ACCENT_COLOR,
        GUI_SETTING_SHOW_TRUNCATED_PROFILE_ACCOUNT,
        GUI_SETTING_SHOW_TRUNCATED_ACCOUNTS,
        GUI_SETTING_SHOW_GROUP_ID,
        TFCSettingKey.CONFIRM_TM_FILES,
        GUI_SETTING_DOUBLE_SPACE_ACTION,
    )),
    ('Contacts', (
        TFCSettingKey.ALLOW_CONTACT_REQUESTS,
        TFCSettingKey.LOG_MESSAGES_BY_DEFAULT,
        TFCSettingKey.LOAD_MESSAGE_LOG_AUTOMATICALLY,
        TFCSettingKey.ACCEPT_FILES_BY_DEFAULT,
        TFCSettingKey.SHOW_NOTIFICATIONS_BY_DEFAULT,
        TFCSettingKey.NEW_MESSAGE_NOTIFY_PREVIEW,
        TFCSettingKey.DEL_MSG_ON_REQUEST,
        TFCSettingKey.RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT,
        TFCSettingKey.RESPECT_WHISPER_MSG_BY_DEFAULT,
    )),
    ('Pre-shared keys', (
        TFCSettingKey.PSK_TIME_COST,
        TFCSettingKey.PSK_MEMORY_COST,
        TFCSettingKey.PSK_PARALLELISM,
    )),
    (ACCESS_CONTROLS_GROUP, (
        TFCSettingKey.AUTH_NEW_LOCAL_KEY,
        TFCSettingKey.AUTH_SEND_MESSAGE,
        TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES,
        TFCSettingKey.AUTH_EDIT_MESSAGE,
        TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY,
        TFCSettingKey.AUTH_CLASSIFY,
        TFCSettingKey.AUTH_PASSTHROUGH,
        TFCSettingKey.AUTH_RESEND_RELAY_SETUP,
        TFCSettingKey.AUTH_SEND_FILE,
        TFCSettingKey.AUTH_DELETE_MESSAGE,
        TFCSettingKey.AUTH_RELAY_SETTINGS,
        TFCSettingKey.AUTH_DECLASSIFY,
        TFCSettingKey.AUTH_WIPE,
        TFCSettingKey.AUTH_CREATE_PROFILE,
        TFCSettingKey.AUTH_MIGRATE_PROFILE,
        TFCSettingKey.AUTH_PROFILE_ONLINE,
        TFCSettingKey.AUTH_DELETE_PROFILE,
        TFCSettingKey.AUTH_CONTACT_ACCOUNT,
        TFCSettingKey.AUTH_PROFILE_SETTINGS,
        TFCSettingKey.AUTH_CONTACT_NICKNAME,
        TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING,
        TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS,
        TFCSettingKey.AUTH_TRAFFIC_MASKING,
        TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT,
        TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
        TFCSettingKey.AUTH_REMOVE_CONTACT,
        TFCSettingKey.AUTH_START_KEY_EXCHANGE,
        TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION,
        TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER,
        TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW,
        TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION,
        TFCSettingKey.AUTH_SHARE_CONTACT,
        TFCSettingKey.AUTH_REMOVE_LOGS,
        TFCSettingKey.AUTH_BLOCK_CONTACT,
        TFCSettingKey.AUTH_START_PSK_IMPORT,
        TFCSettingKey.AUTH_CREATE_JOIN_GROUP,
        TFCSettingKey.AUTH_GROUP_MEMBERS,
        TFCSettingKey.AUTH_GROUP_NAME,
        TFCSettingKey.AUTH_REMOVE_GROUP,
    )),
    ('Traffic Masking', (
        TFCSettingKey.TM_STATIC_DELAY,
        TFCSettingKey.TM_RANDOM_DELAY,
        TFCSettingKey.LOG_FILE_MASKING,
    )),
    ('Unidirectional Data Transfer', (
        TFCSettingKey.SERIAL_BAUDRATE,
        TFCSettingKey.SERIAL_ERROR_CORRECTION,
        TFCSettingKey.AUTOREPLAY_TIMES,
        TFCSettingKey.HASH_RATCHET_MAX_LIMIT,
        TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S,
        TFCSettingKey.DEAD_INTERFACE_PACKET_THLD,
        TFCSettingKey.REQUIRE_RESENDS,
    )),
    ('Files', (
        TFCSettingKey.MAX_DECOMPRESS_SIZE_MB,
    )),
    (DATABASE_PADDING_GROUP, (
        TFCSettingKey.MAX_NUMBER_OF_CONTACTS,
        TFCSettingKey.MAX_NUMBER_OF_GROUPS,
        TFCSettingKey.MAX_NUMBER_OF_GROUP_MEMBERS,
        TFCSettingKey.MAX_NUMBER_OF_PROFILES,
    )),
)

ACCESS_CONTROL_SECTIONS: tuple[
    tuple[str, tuple[tuple[TFCSettingKey, ...], tuple[TFCSettingKey, ...]]], ...
] = (
    ('General', (
        (TFCSettingKey.AUTH_NEW_LOCAL_KEY,
         TFCSettingKey.AUTH_SEND_MESSAGE,
         TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES,
         TFCSettingKey.AUTH_EDIT_MESSAGE,
         TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY,
         TFCSettingKey.AUTH_CLASSIFY,
         TFCSettingKey.AUTH_PASSTHROUGH),
        (TFCSettingKey.AUTH_RESEND_RELAY_SETUP,
         TFCSettingKey.AUTH_SEND_FILE,
         TFCSettingKey.AUTH_DELETE_MESSAGE,
         TFCSettingKey.AUTH_RELAY_SETTINGS,
         TFCSettingKey.AUTH_DECLASSIFY,
         TFCSettingKey.AUTH_WIPE),
    )),
    ('Profile settings', (
        (TFCSettingKey.AUTH_CREATE_PROFILE,
         TFCSettingKey.AUTH_MIGRATE_PROFILE,
         TFCSettingKey.AUTH_PROFILE_ONLINE),
        (TFCSettingKey.AUTH_DELETE_PROFILE,
         TFCSettingKey.AUTH_CONTACT_ACCOUNT,
         TFCSettingKey.AUTH_PROFILE_SETTINGS),
    )),
    ('Contact settings', (
        (TFCSettingKey.AUTH_CONTACT_NICKNAME,
         TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING,
         TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS,
         TFCSettingKey.AUTH_TRAFFIC_MASKING,
         TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT,
         TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
         TFCSettingKey.AUTH_REMOVE_CONTACT,
         TFCSettingKey.AUTH_START_KEY_EXCHANGE),
        (TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION,
         TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER,
         TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW,
         TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION,
         TFCSettingKey.AUTH_SHARE_CONTACT,
         TFCSettingKey.AUTH_REMOVE_LOGS,
         TFCSettingKey.AUTH_BLOCK_CONTACT,
         TFCSettingKey.AUTH_START_PSK_IMPORT),
    )),
    ('Group settings', (
        (TFCSettingKey.AUTH_CREATE_JOIN_GROUP,
         TFCSettingKey.AUTH_GROUP_MEMBERS),
        (TFCSettingKey.AUTH_GROUP_NAME,
         TFCSettingKey.AUTH_REMOVE_GROUP),
    )),
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Conversation Presentation                         │
# └───────────────────────────────────────────────────────────────────────────┘

CONVERSATION_IDENTIFIER_SPACING = 7
MESSAGE_TEXT_BACKGROUND_GRAY    = 60
DEFAULT_MESSAGE_TEXT_CONTRAST   = 87


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Local Key Setup                              │
# └───────────────────────────────────────────────────────────────────────────┘

LOCAL_KEY_CHUNK_LETTERS           = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123'
LOCAL_KEY_CHUNK_SIZE              = 3
LOCAL_KEY_CHUNK_BOX_WIDTH         = 54
LOCAL_KEY_PLACEHOLDER             = '0' * CryptoVarLength.ENCODED_B10_LKPK
LOCAL_KEY_DISPLAY_BACKGROUND_GRAY = 40
LOCAL_KEY_SETUP_INFO              = "See the Help article for Local Key Setup instructions."

# Button scale is relative to 64x36 px; font size is in points.
SECURE_NUMPAD_BUTTON_SCALE = 1.25
SECURE_NUMPAD_FONT_SIZE    = 16


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                   Contact and Key Exchange Presentation                   │
# └───────────────────────────────────────────────────────────────────────────┘

ACCOUNT_CHUNK_SIZE      = 7
NICK_MAX_LENGTH         = CryptoVarLength.PADDING - 1
PUBLIC_KEY_CHUNK_SIZE   = 7
PUBLIC_KEY_GRID_COLUMNS = 4

CAUTION_TEXT_COLOR = TEXT_CAUTION
SUCCESS_TEXT_COLOR = TEXT_NEW

PRINTED_FINGERPRINT_VERIFICATION_PROMPT = (
    'Remember to verify the printed fingerprint against\n'
    'the fingerprints in this window before closing it!'
)
PSK_IMPORT_CLEANUP_WARNING_TEXT = (
    'WARNING: Remember to physically destroy the PSK transmission media (printout or USB flash drive) you used to '
    "import contact's PSK to ensure no copies of it remains. Do NOT give the USB flash drive back your contact. "
    "It's their responsibility to know they can not have it back."
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Help and Asset Paths                            │
# └───────────────────────────────────────────────────────────────────────────┘

TRANSMITTER_HELP_SHOWN_MARKER = Path(DataDir.USER_DATA) / '.tx_gui_help_shown'
TRANSMITTER_GUI_SETTINGS_PATH = Path(DataDir.USER_DATA) / '.tx_gui_settings.json'
ICON_ASSETS_PATH              = Path(__file__).resolve().parents[3] / 'assets' / 'icons'
WIPE_ICON_PATH                = ICON_ASSETS_PATH / 'wipe.png'
HELP_SECTION_SPACING_PATTERN  = re.compile(r'\n(?:[ \t]*\n)+(?=\S)')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Trust Level Presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

TRUST_LEVEL_COLORS = {
    TrustLevel.COMPROMISED  : TRUST_COMPROMISED,
    TrustLevel.TOFU         : TRUST_TOFU,
    TrustLevel.LEVEL_1      : TEXT_CAUTION,
    TrustLevel.LEVEL_2      : TRUST_LEVEL_2,
    TrustLevel.LEVEL_3      : TRUST_LEVEL_3,
    TrustLevel.LEVEL_4      : TRUST_LEVEL_4,
    TrustLevel.LEVEL_5      : TRUST_LEVEL_5,
    TrustLevel.LEVEL_6      : TRUST_LEVEL_6,
    TrustLevel.LEVEL_7      : TRUST_LEVEL_7,
    TrustLevel.LEVEL_8      : TRUST_LEVEL_8,
    TrustLevel.LEVEL_9      : TRUST_LEVEL_9,
    TrustLevel.FACE_TO_FACE : TRUST_FACE_TO_FACE,
}
PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS: dict[TrustLevel, KexStatus] = {
    trust_level: kex_status
    for trust_level, kex_status in PSK_TRUST_LEVEL_TO_KEX_STATUS.items()
    if trust_level != TrustLevel.COMPROMISED
}
PSK_TRUST_LEVEL_TOOLTIPS: dict[TrustLevel, str] = {
    trust_level: KEX_STATUS_DISPLAY_NAMES[kex_status]
    for trust_level, kex_status in PSK_SELECTABLE_TRUST_LEVEL_TO_KEX_STATUS.items()
}
