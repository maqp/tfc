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

from src.backend.receiver.commands.profile_contact import (
    parse_contact_address_change,
    parse_contact_migration,
    parse_profile_contact_identity,
    parse_profile_contact_rename,
)
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import WindowType
from src.database.db_logs import MessageLog

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_masterkey import MasterKey
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


def delete_contact(ser_cmd      : 'SerializedCommand',
                   ts           : datetime,
                   window_list  : 'WindowList',
                   contact_list : 'ContactList',
                   group_list   : 'GroupList',
                   settings     : 'Settings',
                   master_key   : 'MasterKey',
                   key_store    : 'KeyStore',
                   ) -> None:
    """Delete contact from Receiver Program."""
    try:
        profile_pub_key, onion_pub_key = parse_profile_contact_identity(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid contact profile scope.') from exc
    key_store.remove_keyset(onion_pub_key, profile_pub_key)

    try:
        contact = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    except KeyError:
        raise SoftError(f"Receiver has no address '{onion_pub_key.short_address}' to remove.")

    window_list.remove_window(WindowUID.for_contact(contact))

    nick     = contact.nick
    in_group = False
    for group in group_list:
        if group.profile_pub_key != profile_pub_key:
            continue
        if group.remove_members([onion_pub_key]):
            in_group = True

    contact_list.remove_contact(onion_pub_key, profile_pub_key)

    message = f"Removed {nick} ({onion_pub_key.short_address}) from contacts{' and groups' if in_group else ''}."

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, message)

    selector = profile_pub_key.public_bytes_raw + onion_pub_key.public_bytes_raw
    MessageLog(master_key, settings).remove_logs(contact_list, group_list, selector)


def change_nick(ser_cmd      : 'SerializedCommand',
                ts           : datetime,
                window_list  : 'WindowList',
                contact_list : 'ContactList'
                ) -> None:
    """Change nickname of contact."""
    try:
        profile_pub_key, onion_pub_key, nick = parse_profile_contact_rename(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid contact rename payload.') from exc
    try:
        contact = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    except KeyError:
        raise SoftError(f"Error: Receiver has no contact '{onion_pub_key.short_address}' to rename.")

    contact.nick = nick
    contact_list.store_contacts()

    window = window_list.get_or_create_window(WindowUID.for_contact(contact))
    if window.window_type == WindowType.CONTACT:
        window.mark_read()

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, f"Changed address '{onion_pub_key.short_address}' nick to '{nick}'.")


def change_contact_address(ser_cmd      : 'SerializedCommand',
                           ts           : datetime,
                           window_list  : 'WindowList',
                           contact_list : 'ContactList',
                           group_list   : 'GroupList',
                           key_store    : 'KeyStore',
                           message_log  : MessageLog,
                           queues       : 'RxQueue',
                           ) -> None:
    """Install the new address and acknowledge delivery, including resent commands."""
    try:
        profile_pub_key, old_address, new_address, code = parse_contact_address_change(ser_cmd.command_bytes)
        changed = old_address != new_address and contact_list.has_onion_pub_key(old_address, profile_pub_key)
        if changed:
            contact = contact_list.get_contact_by_pub_key(old_address, profile_pub_key)
            if contact_list.has_onion_pub_key(new_address, profile_pub_key):
                raise ValidationError('The new address already belongs to another contact.')
            old_keys = key_store.has_keyset(old_address, profile_pub_key)
            new_keys = key_store.has_keyset(new_address, profile_pub_key)
            if old_keys and new_keys:
                raise ValidationError('The new address already has keys.')
            if not (old_keys or new_keys):
                raise ValidationError('The contact has no established keys to migrate.')

            window = window_list.get_or_create_window(WindowUID.for_contact(contact))
            if old_keys:
                key_store.change_contact_address(profile_pub_key, old_address, new_address)
            message_log.move_contact_logs(profile_pub_key, old_address, profile_pub_key, new_address)
            contact_list.change_contact_address(profile_pub_key, old_address, new_address)
            if any(contact in group.members for group in group_list if group.profile_pub_key == profile_pub_key):
                group_list.store_groups()
            window.window_uid = WindowUID.for_contact(contact)
        else:
            contact = contact_list.get_contact_by_pub_key(new_address, profile_pub_key)
            if not key_store.has_keyset(new_address, profile_pub_key):
                raise ValidationError('The installed contact has no established keys.')
            message_log.move_contact_logs(profile_pub_key, old_address, profile_pub_key, new_address)
            window = window_list.get_or_create_window(WindowUID.for_contact(contact))
    except (KeyError, OSError, ValidationError) as exc:
        raise SoftError(f'Error: Could not change contact address: {exc}') from exc

    if changed:
        message = f'Changed {contact.nick.value} address from {old_address.short_address} to {new_address.short_address}.'
        window_list.sys_msg_win.add_new_system_message(ts, message)
    queues.receiver_conversation_moves.put((WindowUID.for_profile_contact(profile_pub_key, old_address).raw_bytes,
                                             WindowUID.for_profile_contact(profile_pub_key, new_address).raw_bytes))
    window.clear_confirmation_code()
    for retained_message in window:
        window.queue_gui_message(retained_message)
    window.add_new_system_message(ts, f'Confirmation code (to Transmitter): {code.hr_code}')
    window_list.set_active_rx_window(window.window_uid)


def migrate_contact(ser_cmd      : 'SerializedCommand',
                    timestamp    : datetime,
                    window_list  : 'WindowList',
                    contact_list : 'ContactList',
                    group_list   : 'GroupList',
                    key_store    : 'KeyStore',
                    message_log  : MessageLog,
                    queues       : 'RxQueue',
                    ) -> None:
    """Move one contact and its keys, then display the Receiver confirmation code."""
    try:
        migration, code = parse_contact_migration(ser_cmd.command_bytes)
        old_profile     = migration.existing_profile
        new_profile     = migration.new_profile
        contact_key     = migration.contacts_to_migrate[0]
        old_uid         = WindowUID.for_profile_contact(old_profile, contact_key)
        new_uid         = WindowUID.for_profile_contact(new_profile, contact_key)

        # A resent command must also work after Receiver has already moved this contact.
        if contact_list.has_onion_pub_key(contact_key, old_profile):
            contact = contact_list.get_contact_by_pub_key(contact_key, old_profile)
            if contact_list.has_onion_pub_key(contact_key, new_profile):
                raise ValidationError('The destination profile already contains this contact.')
            if any(contact in group.members for group in group_list.get_groups_for_profile(old_profile)):
                raise ValidationError('Remove this contact from its old-profile groups before migrating it.')
            if not (key_store.has_keyset(contact_key, old_profile) or key_store.has_keyset(contact_key, new_profile)):
                raise ValidationError('The contact has no keys to migrate.')
            if key_store.has_keyset(contact_key, old_profile) and key_store.has_keyset(contact_key, new_profile):
                raise ValidationError('The destination profile already contains this contact keyset.')

            contact.set_migration(new_profile, None, code)
            contact_list.store_contacts()
            if key_store.has_keyset(contact_key, old_profile):
                key_store.migrate_contact(old_profile, new_profile, contact_key)
            window = window_list.get_or_create_window(old_uid)
            message_log.move_contact_logs(old_profile, contact_key, new_profile, contact_key)
            contact_list.complete_contact_migration(old_profile, contact_key)
            window.window_uid = new_uid
        else:
            contact = contact_list.get_contact_by_pub_key(contact_key, new_profile)
            if not key_store.has_keyset(contact_key, new_profile):
                raise ValidationError('The migrated contact has no keys in the destination profile.')
            message_log.move_contact_logs(old_profile, contact_key, new_profile, contact_key)
            window = window_list.get_or_create_window(new_uid)
    except (KeyError, OSError, ValidationError) as error:
        raise SoftError(f'Error: Could not migrate contact: {error}') from error

    window.clear_confirmation_code()
    queues.receiver_conversation_moves.put((old_uid.raw_bytes, new_uid.raw_bytes))
    queues.receiver_confirmation_code_clears.put(old_uid.raw_bytes)
    for retained_message in window:
        window.queue_gui_message(retained_message)
    window_list.sys_msg_win.add_new_system_message(timestamp,
                                                   f'Moved {contact.nick.value} to profile U:{new_profile.short_address}.')
    window.add_new_system_message(timestamp, f'Confirmation code (to Transmitter): {code.hr_code}')
    queues.receiver_profile_selection.put(new_profile.public_bytes_raw)
    window_list.set_active_rx_window(new_uid)
