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
from typing import TYPE_CHECKING

from src.backend.receiver.commands.profile_contact import PROFILE_CONTACT_IDENTITY_LENGTH, parse_profile_contact_identity
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import (
    ContactSettingAttr,
    ContactSettingValueHeader,
    CryptoVarLength,
    FieldLength,
    FileReceptionMode,
    RxCommand,
    SELF_DESTRUCT_MSG_TIMER_LABELS,
)
from src.common.types_custom import (
    BoolContactIsBlocked,
    BoolLogMessages,
    BoolRespectSelfDestructMsg,
    BoolRespectMsgDelReq,
    BoolRespectWhisperMsg,
    BoolSettingValue,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntSelfDestructMsgTimer,
)
from src.common.utils.encoding import bytes_to_bool, bytes_to_int
from src.common.utils.strings import separate_header
from src.common.utils.validators import validate_bytes

if TYPE_CHECKING:
    from src.common.entities.contact import Contact
    from src.common.entities.group import Group
    from src.common.entities.serialized_command import SerializedCommand
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.gui.receiver.backend_and_state.window_state import WindowList


def change_self_destruct_msg_timer(ser_cmd      : 'SerializedCommand',
                                   ts           : datetime,
                                   window_list  : 'WindowList',
                                   contact_list : 'ContactList',
                                   ) -> None:
    """Persist a profile-bound self-destruct timer before confirming the change."""
    payload = ser_cmd.command_bytes
    try:
        validate_bytes(payload, is_length=PROFILE_CONTACT_IDENTITY_LENGTH + FieldLength.ENCODED_INTEGER)
        profile_pub_key, onion_pub_key = parse_profile_contact_identity(payload[:-FieldLength.ENCODED_INTEGER])
    except ValidationError as exc:
        raise SoftError('Error: Received invalid self-destructing message setting.') from exc

    timer = IntSelfDestructMsgTimer(bytes_to_int(payload[-FieldLength.ENCODED_INTEGER:]))
    try:
        contact = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    except KeyError as exc:
        raise SoftError(f"Error: Receiver has no contact '{onion_pub_key.short_address}' to set self-destructing messages for.") from exc

    previous_timer = contact.self_destruct_msg_timer
    if previous_timer == timer:
        return

    contact.self_destruct_msg_timer = timer
    try:
        contact_list.store_contacts()
    except (OSError, ValidationError):
        contact.self_destruct_msg_timer = previous_timer
        raise

    value   = SELF_DESTRUCT_MSG_TIMER_LABELS.get(timer, f'{timer} seconds')
    message = f'Self-destructing messages set to {value} for contact {contact.nick}.'
    window_list.sys_msg_win.add_new_system_message(ts, message)


def get_contact_setting(contact: 'Contact', attr: ContactSettingAttr) -> bool | FileReceptionMode:
    """Return a contact-level setting."""
    if   attr == ContactSettingAttr.LOG_MESSAGES:          return contact.log_messages
    elif attr == ContactSettingAttr.FILE_RECEPTION:        return contact.file_reception
    elif attr == ContactSettingAttr.NOTIFICATIONS:         return contact.notifications
    elif attr == ContactSettingAttr.MESSAGE_PREVIEW:       return contact.show_message_preview
    elif attr == ContactSettingAttr.RESPECT_WHISPER:       return contact.respect_whisper_msg
    elif attr == ContactSettingAttr.RESPECT_SELF_DESTRUCT: return contact.respect_self_destruct_msg
    else:                                                  return contact.respect_msg_del_req  # attr == ContactSettingAttr.RESPECT_MSG_DEL


def set_contact_setting(contact : 'Contact',
                        attr    : ContactSettingAttr,
                        value   : BoolSettingValue | FileReceptionMode
                        ) -> None:
    """Update a contact-level setting."""
    if attr == ContactSettingAttr.FILE_RECEPTION:
        if not isinstance(value, FileReceptionMode):
            raise TypeError('Expected a file reception mode.')
        contact.file_reception = value
        return

    if   attr == ContactSettingAttr.LOG_MESSAGES:          contact.log_messages              = BoolLogMessages            (bool(value))
    elif attr == ContactSettingAttr.NOTIFICATIONS:         contact.notifications             = BoolShowNotifications      (bool(value))
    elif attr == ContactSettingAttr.MESSAGE_PREVIEW:       contact.show_message_preview      = BoolShowMessagePreview     (bool(value))
    elif attr == ContactSettingAttr.RESPECT_WHISPER:       contact.respect_whisper_msg       = BoolRespectWhisperMsg      (bool(value))
    elif attr == ContactSettingAttr.RESPECT_SELF_DESTRUCT: contact.respect_self_destruct_msg = BoolRespectSelfDestructMsg (bool(value))
    else:                                                  contact.respect_msg_del_req       = BoolRespectMsgDelReq       (bool(value))  # attr == ContactSettingAttr.RESPECT_MSG_DEL


def get_group_setting(group : 'Group',
                      attr  : ContactSettingAttr
                      ) -> bool:
    """Return a group-level boolean setting."""
    if   attr == ContactSettingAttr.LOG_MESSAGES:    return group.log_messages
    elif attr == ContactSettingAttr.NOTIFICATIONS:   return group.notifications
    elif attr == ContactSettingAttr.MESSAGE_PREVIEW: return group.show_message_preview
    raise ValueError(f'Invalid group setting attribute {attr}.')


def set_group_setting(group : 'Group',
                      attr  : ContactSettingAttr,
                      value : BoolSettingValue
                      ) -> None:
    """Update a group-level boolean setting."""
    if attr == ContactSettingAttr.LOG_MESSAGES:
        group.log_messages = BoolLogMessages(bool(value))
        return
    if attr == ContactSettingAttr.NOTIFICATIONS:
        group.notifications = BoolShowNotifications(bool(value))
        return
    if attr == ContactSettingAttr.MESSAGE_PREVIEW:
        group.show_message_preview = BoolShowMessagePreview(bool(value))
        return
    raise ValueError(f'Invalid group setting attribute {attr}.')


def change_setting_for_one_window(attr         : ContactSettingAttr,
                                  contact_only : bool,
                                  b_value      : BoolSettingValue | FileReceptionMode,
                                  contact_list : 'ContactList',
                                  group_list   : 'GroupList',
                                  window_list  : 'WindowList',
                                  window_uid   : WindowUID,
                                  ) -> tuple[str, str, str, str]:
    """Change setting for contacts in specified window."""
    if not window_list.has_window(window_uid):
        raise SoftError(f"Error: Found no window for UID '{str(window_uid)[:10]}'.")

    window = window_list.get_or_create_window(window_uid)

    if contact_only:
        changed = any(get_contact_setting(member, attr) != b_value for member in window.window_contacts)
    else:
        if window.is_group_window:
            group = window.group
            assert group is not None
            changed = get_group_setting(group, attr) != b_value
        else:
            contact = window.contact
            assert contact is not None
            changed = get_contact_setting(contact, attr) != b_value

    status    = 'has been'    if changed                                 else 'was already'
    specifier = 'members in ' if (contact_only and window.is_group_window) else ''
    w_type    = window.window_type
    w_name    = f' {window.window_name}.'

    # Set values
    if window.is_contact_window or (window.is_group_window and contact_only):
        for c in window.window_contacts:
            set_contact_setting(c, attr, b_value)
        contact_list.store_contacts()

    elif window.is_group_window and window.group is not None:
        set_group_setting(window.group, attr, BoolSettingValue(bool(b_value)))
        group_list.store_groups()

    return status, specifier, w_type, w_name


def change_setting_for_all_contacts(attr         : ContactSettingAttr,
                                    contact_only : bool,
                                    b_value      : BoolSettingValue | FileReceptionMode,
                                    contact_list : 'ContactList',
                                    group_list   : 'GroupList'
                                    ) -> tuple[str, str, str, str]:
    """Change settings for all contacts (and groups)."""
    values = [get_contact_setting(contact, attr) for contact in contact_list.get_list_of_contacts()]
    values += [get_group_setting(group, attr)    for group   in group_list] if not contact_only else []

    status    = 'was already' if all(value == b_value for value in values) else 'has been'
    specifier = 'every '
    w_type    = 'contact'
    w_name    = '.' if contact_only else ' and group.'

    # Set values
    for c in contact_list.get_list_of_contacts():
        set_contact_setting(c, attr, b_value)

    contact_list.store_contacts()

    if not contact_only:
        for g in group_list:
            set_group_setting(g, attr, BoolSettingValue(bool(b_value)))
        group_list.store_groups()

    return status, specifier, w_type, w_name


def change_contact_setting(ser_cmd      : 'SerializedCommand',
                           ts           : datetime,
                           window_list  : 'WindowList',
                           contact_list : 'ContactList',
                           group_list   : 'GroupList',
                           header       : RxCommand
                           ) -> None:
    """Change contact/group related setting."""
    if header == RxCommand.CH_FILE_RECV:
        change_file_reception_mode(ser_cmd.command_bytes, ts, window_list, contact_list, group_list)
        return

    setting, win_uid_bytes = separate_header(ser_cmd.command_bytes, FieldLength.CONTACT_SETTING_HEADER)

    rx_command, desc, contact_only = {
        RxCommand.CH_LOGGING               : (ContactSettingAttr.LOG_MESSAGES,          'Logging of messages',               False),
        RxCommand.CH_MSG_PREVIEW           : (ContactSettingAttr.MESSAGE_PREVIEW,       'Message preview',                   False),
        RxCommand.CH_NOTIFY                : (ContactSettingAttr.NOTIFICATIONS,         'Unread counter',                    False),
        RxCommand.CH_RESPECT_WHISPER       : (ContactSettingAttr.RESPECT_WHISPER,       'Respect whisper messages',          True),
        RxCommand.CH_RESPECT_SELF_DESTRUCT : (ContactSettingAttr.RESPECT_SELF_DESTRUCT, 'Respect self-destructing messages', True),
        RxCommand.CH_RESPECT_MSG_DEL       : (ContactSettingAttr.RESPECT_MSG_DEL,       'Respect message-deletion requests', True),
    }[header]

    setting_header = ContactSettingValueHeader(setting)
    change_all     = setting_header in [ContactSettingValueHeader.ENABLE_ALL,
                                        ContactSettingValueHeader.DISABLE_ALL]

    action, b_value = {
        ContactSettingValueHeader.ENABLE:      ('enabled',  BoolSettingValue( True)),
        ContactSettingValueHeader.ENABLE_ALL:  ('enabled',  BoolSettingValue( True)),
        ContactSettingValueHeader.DISABLE:     ('disabled', BoolSettingValue(False)),
        ContactSettingValueHeader.DISABLE_ALL: ('disabled', BoolSettingValue(False)),
    }[setting_header]

    if change_all: status, specifier, w_type, w_name = change_setting_for_all_contacts(rx_command, contact_only, b_value, contact_list, group_list)
    else:          status, specifier, w_type, w_name = change_setting_for_one_window  (rx_command, contact_only, b_value, contact_list, group_list,
                                                                                       window_list, WindowUID(win_uid_bytes))

    message = f'{desc} {status} {action} for {specifier}{w_type}{w_name}'

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, message)


def change_file_reception_mode(payload      : bytes,
                               ts           : datetime,
                               window_list  : 'WindowList',
                               contact_list : 'ContactList',
                               group_list   : 'GroupList',
                               ) -> None:
    """Apply one mode byte to a profile-scoped contact or to all contacts."""
    mode_byte, uid_bytes = separate_header(payload, FieldLength.ENCODED_BYTE)
    try:
        validate_bytes(mode_byte, is_length=FieldLength.ENCODED_BYTE)
        if uid_bytes:
            validate_bytes(uid_bytes, is_length=CryptoVarLength.BLAKE2_DIGEST)
        mode = FileReceptionMode(mode_byte[0])
    except (ValueError, ValidationError) as exc:
        raise SoftError('Error: Received invalid file reception setting.') from exc

    attr = ContactSettingAttr.FILE_RECEPTION
    if uid_bytes:
        status, specifier, w_type, w_name = change_setting_for_one_window(
            attr, True, mode, contact_list, group_list, window_list, WindowUID(uid_bytes))
    else:
        status, specifier, w_type, w_name = change_setting_for_all_contacts(attr, True, mode, contact_list, group_list)

    message = f'File reception {status} set to “{mode.label}” for {specifier}{w_type}{w_name}'
    window_list.sys_msg_win.add_new_system_message(ts, message)


def set_contact_blocked(ser_cmd      : 'SerializedCommand',
                        ts           : datetime,
                        window_list  : 'WindowList',
                        contact_list : 'ContactList',
                        ) -> None:
    """Persist a profile-bound blocking state before confirming the change."""
    payload = ser_cmd.command_bytes
    try:
        validate_bytes(payload, is_length=PROFILE_CONTACT_IDENTITY_LENGTH + FieldLength.ENCODED_BOOLEAN)

        profile_pub_key, onion_pub_key = parse_profile_contact_identity(payload[:-FieldLength.ENCODED_BOOLEAN])
        blocked_byte                   = payload[-FieldLength.ENCODED_BOOLEAN:]

        if blocked_byte not in (b'\x00', b'\x01'):
            raise ValidationError('Contact blocking state must be encoded as 0x00 or 0x01.')
    except ValidationError as exc:
        raise SoftError('Error: Received invalid contact blocking setting.') from exc

    is_blocked = BoolContactIsBlocked(bytes_to_bool(blocked_byte))
    try:
        contact = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    except KeyError as exc:
        raise SoftError(f"Error: Receiver has no contact '{onion_pub_key.short_address}' to set blocking for.") from exc

    previous_state = contact.is_blocked
    if previous_state == is_blocked:
        return

    contact.is_blocked = is_blocked
    try:
        contact_list.store_contacts()
    except (OSError, ValidationError):
        contact.is_blocked = previous_state
        raise

    action = 'Blocked' if is_blocked else 'Unblocked'
    window_list.sys_msg_win.add_new_system_message(ts, f'{action} contact {contact.nick}.')
