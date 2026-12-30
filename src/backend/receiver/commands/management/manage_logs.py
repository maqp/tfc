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

from datetime import datetime
from typing import Optional as O, TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.backend.commands.message_search import MessageSearchCommand
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CryptoVarLength, FieldLength, RxCommand
from src.common.types_custom import BoolExportLog, IntMsgToLoad
from src.common.utils.encoding import bytes_to_int
from src.common.utils.strings import separate_header
from src.database.db_logs import MessageLog

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_masterkey import MasterKey
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


def remove_message_log(ser_cmd      : 'SerializedCommand',
                       window_list  : 'WindowList',
                       contact_list : 'ContactList',
                       group_list   : 'GroupList',
                       settings     : 'Settings',
                       master_key   : 'MasterKey',
                       queues       : 'O[RxQueue]' = None
                       ) -> None:
    """Remove persistent and ephemeral log entries for contact or group."""
    message_log = MessageLog(master_key, settings)
    selector, is_contact = message_log.parse_log_selector(ser_cmd.command_bytes)
    if is_contact and len(selector) == 64:
        profile_bytes, contact_bytes = separate_header(selector, CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
        window_uid = WindowUID.for_profile_contact(OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes)),
                                                   OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(contact_bytes)))
    elif not is_contact and len(selector) > FieldLength.GROUP_ID:
        profile_bytes, group_bytes = separate_header(selector, CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
        window_uid = WindowUID.for_profile_group(OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes)),
                                                 GroupID(group_bytes))
    else:
        window_uid = WindowUID(selector)

    try:
        message_log.remove_logs(contact_list, group_list, selector)
    except SoftError:
        _clear_ephemeral_message_log(window_list, window_uid, queues)
        raise
    else:
        _clear_ephemeral_message_log(window_list, window_uid, queues)


def _clear_ephemeral_message_log(window_list : 'WindowList',
                                 window_uid  : WindowUID,
                                 queues      : 'O[RxQueue]'
                                 ) -> None:
    """Clear Receiver's in-session message log for a removed log selector."""
    if not window_list.has_window(window_uid):
        return

    window = window_list.get_or_create_window(window_uid)
    window.clear_message_log()

    if window_list.gui_message_queue is not None and queues is not None:
        queues.receiver_screen_resets.put(window_uid.raw_bytes)


def show_logs(ser_cmd      : 'SerializedCommand',
              window_list  : 'WindowList',
              contact_list : 'ContactList',
              settings     : 'Settings',
              master_key   : 'MasterKey'
              ) -> None:
    """Display the selected log by message count or from an inclusive Unix second."""
    encoded_value, uid = separate_header(ser_cmd.command_bytes, FieldLength.ENCODED_INTEGER)
    if len(encoded_value) != FieldLength.ENCODED_INTEGER:
        raise SoftError('Invalid message-history command.', output=False)

    window_uid = WindowUID(uid)
    value      = bytes_to_int(encoded_value)
    since      = None
    if ser_cmd.raw_bytes.startswith(RxCommand.LOG_DISPLAY_SINCE):
        if len(uid) != CryptoVarLength.BLAKE2_DIGEST or window_uid not in window_list.window_selectors:
            raise SoftError('Invalid message-history conversation.', output=False)
        since = value
        value = 0

    no_messages = IntMsgToLoad(value)
    window      = window_list.get_or_create_window(window_uid)

    if window_list.message_history_queue is not None:
        window_list.set_active_rx_window(window.window_uid)
        window_list.message_history_queue.put((window.window_uid.raw_bytes, int(no_messages), since))
        return

    message_log = MessageLog(master_key, settings)
    selection   = window.message_log_selection
    message_log.export_logs(contact_list,
                            selection,
                            msg_to_load = no_messages,
                            since       = since)


def search_logs(ser_cmd     : 'SerializedCommand',
                window_list : 'WindowList',
                queues      : 'RxQueue',
                ) -> None:
    """Validate an encrypted search request and hand it to the Receiver GUI."""
    try:
        command = MessageSearchCommand.from_serialized_command(ser_cmd)
    except ValidationError as error:
        raise SoftError('Invalid message-search command.', output=False) from error
    window_list.get_or_create_window(command.window_uid)
    window_list.set_active_rx_window(command.window_uid)
    queues.receiver_message_searches.put((command.window_uid.raw_bytes, command.query, command.include_history))


def export_logs(ser_cmd      : 'SerializedCommand',
                ts           : datetime,
                window_list  : 'WindowList',
                contact_list : 'ContactList',
                settings     : 'Settings',
                master_key   : 'MasterKey',
                queues       : 'O[RxQueue]' = None,
                ) -> None:
    """Display or export log file for the active window.

    Having the capability to export the log file from the encrypted
    database is a bad idea, but as it's required by the GDPR
    (https://gdpr-info.eu/art-20-gdpr/), it should be done as securely
    as possible.

    Therefore, before allowing export, TFC will ask for the master
    password to ensure no unauthorized user who gains momentary
    access to the system can the export logs from the database.
    """
    ser_no_msg, uid = separate_header(ser_cmd.command_bytes, FieldLength.ENCODED_INTEGER)
    no_messages     = IntMsgToLoad(bytes_to_int(ser_no_msg))
    window          = window_list.get_or_create_window(WindowUID(uid))
    selection       = window.message_log_selection

    try:
        MessageLog(master_key, settings).export_logs(contact_list,
                                                     selection,
                                                     msg_to_load = no_messages,
                                                     export      = BoolExportLog(True))
    except SoftError as error:
        if (queues is not None
                and error.message.startswith('No logged messages for ')):
            queues.receiver_empty_log_accesses.put((window.window_uid.raw_bytes, True))
        raise
    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, f"Exported log file of {window.window_type} '{window.window_name}'.")
