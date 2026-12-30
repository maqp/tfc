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

import time

from typing import TYPE_CHECKING

import nacl.exceptions

from src.backend.receiver.commands.management.manage_contacts import change_contact_address, change_nick, delete_contact, migrate_contact
from src.backend.receiver.commands.management.manage_groups import group_add, group_create, group_delete, group_remove, group_rename
from src.backend.receiver.commands.management.manage_logs import export_logs, remove_message_log, search_logs, show_logs
from src.backend.receiver.commands.management.manage_order import sort_conversations, sort_profiles
from src.backend.receiver.commands.management.manage_profiles import profile_create, profile_delete, profile_rename, profile_select, profile_snapshot
from src.backend.receiver.commands.management.manage_settings_contact import change_contact_setting, change_self_destruct_msg_timer, set_contact_blocked
from src.backend.receiver.commands.management.manage_settings_system import change_setting
from src.backend.receiver.commands.management.manage_theme import set_accent_color, set_contact_address_scope, set_group_id_scope, set_profile_address_scope
from src.backend.receiver.commands.management.manage_windows import clear_confirmation_code, win_select
from src.backend.receiver.commands.security.authorize_file_import import authorize_file_import
from src.backend.receiver.commands.security.change_master_key import change_master_key
from src.backend.receiver.commands.security.clear_packet_history import clear_packet_tracking_history
from src.backend.receiver.commands.security.clear_screens import clear_screen_command, reset_screen
from src.backend.receiver.commands.security.exit_wipe import exit_tfc, wipe_system
from src.backend.receiver.commands.security.lock_screen import lock_screen
from src.backend.receiver.files.passthrough_file import receive_passthrough_file
from src.backend.receiver.key_exchanges.hybrid_key import key_ex_hybrid
from src.backend.receiver.key_exchanges.local_key import local_key_rdy
from src.backend.receiver.key_exchanges.pending_contact import key_ex_add_pending_contact
from src.backend.receiver.key_exchanges.pre_shared_key import key_ex_psk_reset, key_ex_psk_rx, key_ex_psk_tx
from src.common.entities.assembly_packet import CommandAssemblyPacket
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import RxCommand

if TYPE_CHECKING:
    from src.backend.receiver.payload_buffer import PayloadBuffer
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_local_key import LocalKeyDB
    from src.database.db_logs import MessageLog
    from src.database.db_masterkey import MasterKey
    from src.database.db_profiles import ProfileDirectory
    from src.database.db_settings import Settings
    from src.datagrams.tx_rx.command import DatagramReceiverCommand
    from src.gui.receiver.backend_and_state.window_state import WindowList


def handle_command_datagram(datagram     : 'DatagramReceiverCommand',
                            window_list  : 'WindowList',
                            payload_buf  : 'PayloadBuffer',
                            contact_list : 'ContactList',
                            group_list   : 'GroupList',
                            key_store    : 'KeyStore',
                            local_key_db : 'LocalKeyDB',
                            msg_log      : 'MessageLog',
                            settings     : 'Settings',
                            master_key   : 'MasterKey',
                            profiles     : 'ProfileDirectory',
                            gateway      : 'Gateway',
                            queues       : 'RxQueue'
                            ) -> None:
    """Decrypt command assembly packet and process command."""
    timestamp       = datagram.ts
    assembly_packet = decrypt_command_datagram(window_list, local_key_db, datagram)
    command_payload = payload_buf.get_command_payload()
    command_payload.add_assembly_packet(assembly_packet)

    # Payload assembly rejects traffic-masking noise before activity is recorded.
    settings.last_user_activity = time.monotonic()

    if not command_payload.is_complete:
        raise SoftError('Incomplete command.', output=False)

    try:
        header, ser_cmd = command_payload.assemble_command(settings.max_decompress_size_mb)

        if   header == RxCommand.LOCAL_KEY_RDY:               local_key_rdy                 (         timestamp, window_list, contact_list,                                             local_key_db,            queues)
        elif header == RxCommand.CLASSIFY_FILE:               authorize_file_import         (ser_cmd,            payload_buf                                                                                           )
        elif header == RxCommand.PASSTHROUGH_FILE:            receive_passthrough_file      (ser_cmd,            window_list,                                                                                    queues)
        elif header == RxCommand.WIN_SELECT:                  win_select                    (ser_cmd,            window_list,                                                                                    queues)
        elif header == RxCommand.CLEAR_PACKET_HISTORY:        clear_packet_tracking_history (                    window_list,                           settings,                                                queues)
        elif header == RxCommand.CLEAR_SCREEN:                clear_screen_command          (                                                                                                                    queues)
        elif header == RxCommand.RESET_SCREEN:                reset_screen                  (ser_cmd,            window_list,                                                                                    queues)
        elif header == RxCommand.LOCK_SCREEN:                 lock_screen                   (         timestamp,                                                                                                 queues)
        elif header == RxCommand.EXIT_PROGRAM:                exit_tfc                      (                                                                                                                    queues)
        elif header == RxCommand.LOG_DISPLAY:                 show_logs                     (ser_cmd,            window_list, contact_list,             settings, master_key                                           )
        elif header == RxCommand.LOG_DISPLAY_SINCE:           show_logs                     (ser_cmd,            window_list, contact_list,             settings, master_key                                           )
        elif header == RxCommand.LOG_SEARCH:                  search_logs                   (ser_cmd,            window_list,                                                                                    queues)
        elif header == RxCommand.LOG_EXPORT:                  export_logs                   (ser_cmd, timestamp, window_list, contact_list,             settings, master_key,                                    queues)
        elif header == RxCommand.LOG_REMOVE:                  remove_message_log            (ser_cmd,            window_list, contact_list, group_list, settings, master_key,                                    queues)
        elif header == RxCommand.CH_MASTER_KEY:               change_master_key             (msg_log, timestamp, window_list, contact_list, group_list, settings, master_key, key_store, local_key_db, profiles, queues)
        elif header == RxCommand.CH_NICKNAME:                 change_nick                   (ser_cmd, timestamp, window_list, contact_list,                                                                            )
        elif header == RxCommand.CH_ACCOUNT_CLOSE_CCODE:      clear_confirmation_code       (ser_cmd,            window_list,                                                                                    queues)
        elif header == RxCommand.CH_CONTACT_ACCOUNT:          change_contact_address        (ser_cmd, timestamp, window_list, contact_list, group_list,                       key_store, msg_log,                queues)
        elif header == RxCommand.MIGRATE_CONTACT:             migrate_contact               (ser_cmd, timestamp, window_list, contact_list, group_list,                       key_store, msg_log,                queues)
        elif header == RxCommand.CH_SETTING:                  change_setting                (ser_cmd, timestamp, window_list, contact_list, group_list, settings,             key_store, gateway,                queues)
        elif header == RxCommand.CH_LOGGING:                  change_contact_setting        (ser_cmd, timestamp, window_list, contact_list, group_list,                                  header                        )
        elif header == RxCommand.CH_FILE_RECV:                change_contact_setting        (ser_cmd, timestamp, window_list, contact_list, group_list,                                  header                        )
        elif header == RxCommand.CH_RESPECT_WHISPER:          change_contact_setting        (ser_cmd, timestamp, window_list, contact_list, group_list,                                  header                        )
        elif header == RxCommand.CH_RESPECT_SELF_DESTRUCT:    change_contact_setting        (ser_cmd, timestamp, window_list, contact_list, group_list,                                  header                        )
        elif header == RxCommand.CH_RESPECT_MSG_DEL:          change_contact_setting        (ser_cmd, timestamp, window_list, contact_list, group_list,                                  header                        )
        elif header == RxCommand.CH_MSG_PREVIEW:              change_contact_setting        (ser_cmd, timestamp, window_list, contact_list, group_list,                                  header                        )
        elif header == RxCommand.CH_NOTIFY:                   change_contact_setting        (ser_cmd, timestamp, window_list, contact_list, group_list,                                  header                        )
        elif header == RxCommand.CH_SELF_DESTRUCT_MSG_TIMER:  change_self_destruct_msg_timer(ser_cmd, timestamp, window_list, contact_list                                                                             )
        elif header == RxCommand.BLOCK_CONTACT:               set_contact_blocked           (ser_cmd, timestamp, window_list, contact_list                                                                             )
        elif header == RxCommand.SET_ACCENT_COLOR:            set_accent_color              (ser_cmd,                                                                                                            queues)
        elif header == RxCommand.SET_PROFILE_ACCOUNT_SCOPE:   set_profile_address_scope     (ser_cmd,                                                                                                            queues)
        elif header == RxCommand.SET_CONTACT_ACCOUNT_SCOPE:   set_contact_address_scope     (ser_cmd,                                                                                                            queues)
        elif header == RxCommand.SET_GROUP_ID_SCOPE:          set_group_id_scope            (ser_cmd,                                                                                                            queues)
        elif header == RxCommand.PROFILE_SNAPSHOT:            profile_snapshot              (ser_cmd, profiles,               contact_list, group_list,                          key_store                             )
        elif header == RxCommand.PROFILE_CREATE:              profile_create                (ser_cmd, profiles,               contact_list, group_list,                          key_store                             )
        elif header == RxCommand.PROFILE_RENAME:              profile_rename                (ser_cmd, profiles                                                                                                         )
        elif header == RxCommand.PROFILE_DELETE:              profile_delete                (ser_cmd, profiles,               contact_list, group_list,                          key_store                             )
        elif header == RxCommand.PROFILE_SELECT:              profile_select                (ser_cmd, profiles,                                                                                                  queues)
        elif header == RxCommand.SORT_PROFILES:               sort_profiles                 (ser_cmd, profiles                                                                                                         )
        elif header == RxCommand.SORT_PROFILES_PINNED:        sort_profiles                 (ser_cmd, profiles,                                                                                             pinned=True)
        elif header == RxCommand.SORT_CONVERSATIONS:          sort_conversations            (ser_cmd, profiles,               contact_list, group_list                                                                 )
        elif header == RxCommand.SORT_CONVERSATIONS_PINNED:   sort_conversations            (ser_cmd, profiles,               contact_list, group_list,                                                     pinned=True)
        elif header == RxCommand.GROUP_CREATE:                group_create                  (ser_cmd, timestamp, window_list, contact_list, group_list, settings                                                       )
        elif header == RxCommand.GROUP_ADD:                   group_add                     (ser_cmd, timestamp, window_list, contact_list, group_list, settings                                                       )
        elif header == RxCommand.GROUP_REMOVE:                group_remove                  (ser_cmd, timestamp, window_list, contact_list, group_list                                                                 )
        elif header == RxCommand.GROUP_DELETE:                group_delete                  (ser_cmd, timestamp, window_list,               group_list                                                                 )
        elif header == RxCommand.GROUP_RENAME:                group_rename                  (ser_cmd, timestamp, window_list, contact_list, group_list                                                                 )
        elif header == RxCommand.ADD_PENDING_CONTACT:         key_ex_add_pending_contact    (ser_cmd, timestamp, window_list, contact_list,             settings,               key_store,                      queues )
        elif header == RxCommand.KEY_EX_ECDHE:                key_ex_hybrid                 (ser_cmd, timestamp, window_list, contact_list,             settings,               key_store,                       queues)
        elif header == RxCommand.KEY_EX_PSK_TX:               key_ex_psk_tx                 (ser_cmd, timestamp, window_list, contact_list,             settings,               key_store                              )
        elif header == RxCommand.KEY_EX_PSK_RX:               key_ex_psk_rx                 (ser_cmd, timestamp, window_list, contact_list,             settings,               key_store,                       queues)
        elif header == RxCommand.KEY_EX_PSK_RESET:            key_ex_psk_reset              (ser_cmd, timestamp, window_list, contact_list,                                     key_store                              )
        elif header == RxCommand.KEY_EX_CONFIRM:              clear_confirmation_code       (ser_cmd,            window_list,                                                                                    queues)
        elif header == RxCommand.REMOVE_CONTACT:              delete_contact                (ser_cmd, timestamp, window_list, contact_list, group_list, settings,  master_key,  key_store,                             )
        elif header == RxCommand.WIPE_SYSTEM:                 wipe_system                   (                                                                                                                    queues)
        raise SoftError('Command completed.', output=False)
    finally:
        command_payload.clear_assembly_packets()


def decrypt_command_datagram(window_list  : 'WindowList',
                             local_key_db : 'LocalKeyDB',
                             datagram     : 'DatagramReceiverCommand',
                             ) -> CommandAssemblyPacket:
    """Decrypt command datagram."""
    try:
        ratchet_offset = local_key_db.auth_and_decrypt_header(datagram.ct_header)
    except (nacl.exceptions.CryptoError, ValidationError):
        raise SoftError('Warning! Received command had an invalid header MAC. Please re-run local key setup', window=window_list.sys_msg_win)

    try:
        command_assembly_packet = local_key_db.auth_and_decrypt_packet(datagram.ct_assembly_packet, offset=ratchet_offset)
    except (nacl.exceptions.CryptoError, ValidationError):
        raise SoftError('Warning! Received command had an invalid payload MAC.', window=window_list.sys_msg_win)

    return command_assembly_packet
