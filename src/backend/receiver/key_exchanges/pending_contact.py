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

from contextlib import nullcontext
from datetime import datetime
from typing import Optional as O, TYPE_CHECKING

from src.backend.receiver.commands.profile_contact import parse_pending_profile_contact
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength, KexStatus
from src.database.rekeying import contact_key_update

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_keys import KeyStore
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


def key_ex_add_pending_contact(ser_cmd      : 'SerializedCommand',
                               ts           : datetime,
                               window_list  : 'WindowList',
                               contact_list : 'ContactList',
                               settings     : 'Settings',
                               key_store    : 'O[KeyStore]' = None,
                               queues       : 'O[RxQueue]'  = None,
                               ) -> None:
    """Create a pending contact and display its code only after storage succeeds."""
    try:
        pending_contact = parse_pending_profile_contact(ser_cmd.command_bytes[:-FieldLength.CONFIRM_CODE])
        code            = ConfirmationCode(ser_cmd.command_bytes[-FieldLength.CONFIRM_CODE:])
    except ValidationError as exc:
        raise SoftError('Error: Received invalid pending contact payload') from exc

    onion_pub_key          = pending_contact.contact_pub_key
    profile_pub_key        = pending_contact.profile_pub_key
    nick                   = pending_contact.nick
    contact_already_exists = contact_list.has_onion_pub_key(onion_pub_key, profile_pub_key)

    # Removing stale keys and marking the contact pending must survive together.
    with contact_key_update(contact_list, key_store) if key_store is not None else nullcontext():
        if (key_store is not None and contact_already_exists
                and key_store.has_keyset(onion_pub_key, profile_pub_key)):
            key_store.remove_keyset(onion_pub_key, profile_pub_key)
        elif key_store is not None:
            # A contact without keys still needs a complete staged database pair.
            key_store.store_keys()

        contact_list.add_contact(onion_pub_key,
                                 nick,
                                 FingerprintUser.generate_zero_fp(),
                                 FingerprintContact.generate_zero_fp(),
                                 KexStatus.PUB_KEY_PENDING,
                                 settings.log_messages_by_default,
                                 settings.accept_files_by_default,
                                 settings.show_notifications_by_default,
                                 profile_pub_key)

    if contact_already_exists:
        system_msg = (f'Set contact {nick} back to pending key exchange. '
                      f'You and your contact need to complete the key exchange first.')
    else:
        system_msg = (f'Added pending contact {nick}. '
                      f'You and your contact need to complete the key exchange first.')
    window_list.sys_msg_win.add_new_system_message(ts, system_msg)

    contact     = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    window_uid  = WindowUID.for_contact(contact)
    contact_win = window_list.get_or_create_window(window_uid)
    contact_win.clear_confirmation_code()
    contact_win.add_new_system_message(ts, f'Confirmation code (to Transmitter): {code.hr_code}')
    if queues is not None:
        queues.receiver_profile_selection.put(profile_pub_key.public_bytes_raw)
    window_list.set_active_rx_window(window_uid)
