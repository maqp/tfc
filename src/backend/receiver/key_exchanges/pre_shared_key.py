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

from src.backend.receiver.commands.profile_contact import parse_profile_contact_identity, parse_profile_contact_keyset
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_symmetric import HeaderKeyContact, MessageKeyContact
from src.common.entities.confirm_code import ConfirmationCode
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import CryptoVarLength, FieldLength, KexStatus

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_keys import KeyStore
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


def key_ex_psk_tx(ser_cmd      : 'SerializedCommand',
                  ts           : datetime,
                  window_list  : 'WindowList',
                  contact_list : 'ContactList',
                  settings     : 'Settings',
                  key_store    : 'KeyStore'
                  ) -> None:
    """Add contact and Tx-PSKs."""
    # ┌──────────────┐
    # │ Parse fields │
    # └──────────────┘
    try:
        parsed = parse_profile_contact_keyset(ser_cmd.command_bytes[:-FieldLength.CONFIRM_CODE],
                                              allow_zero_receive_keys=True)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid contact key-delivery payload') from exc

    onion_pub_key   = parsed.contact_pub_key
    profile_pub_key = parsed.profile_pub_key
    tx_hk           = parsed.tx_header_key
    tx_mk           = parsed.tx_message_key
    nick            = parsed.nick

    # ┌──────────────────┐
    # │ Add contact/keys │
    # └──────────────────┘
    contact_list.add_contact(onion_pub_key,
                             nick,
                             FingerprintUser.generate_zero_fp(),
                             FingerprintContact.generate_zero_fp(),
                             KexStatus.PSK_NO_RX_PSK,
                             settings.log_messages_by_default,
                             settings.accept_files_by_default,
                             settings.show_notifications_by_default,
                             profile_pub_key,
                             parsed.kex_type)

    # Older Transmitters sent random placeholders. Store zero keys for all
    # pending receive PSKs so incoming messages wait for the real keys.
    key_store.add_keyset(onion_pub_key   = onion_pub_key,
                         tx_hk           = tx_hk,
                         tx_mk           = tx_mk,
                         rx_hk           = HeaderKeyContact.generate_zero_key(),
                         rx_mk           = MessageKeyContact.generate_zero_key(),
                         profile_pub_key = profile_pub_key)

    # ---

    c_code      = ConfirmationCode(ser_cmd.command_bytes[-FieldLength.CONFIRM_CODE:]).hr_code
    message     = f'Added Tx-side PSK for {nick} ({onion_pub_key.short_address}).'
    contact_msg = f'Confirmation code (to Transmitter): {c_code}'
    contact     = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    window_uid  = WindowUID.for_contact(contact)
    contact_win = window_list.get_or_create_window(window_uid)

    contact_win.pending_psk_confirmation = None
    window_list.sys_msg_win.add_new_system_message(ts, message)
    contact_win.add_new_system_message(ts, contact_msg)
    window_list.set_active_rx_window(window_uid)


def key_ex_psk_rx(ser_cmd      : 'SerializedCommand',
                  ts           : datetime,
                  window_list  : 'WindowList',
                  contact_list : 'ContactList',
                  settings     : 'Settings',
                  key_store    : 'KeyStore',
                  queues       : 'RxQueue',
                  ) -> None:
    """Import Rx-PSK of contact."""
    _ = settings

    # ┌──────────────┐
    # │ Parse fields │
    # └──────────────┘
    try:
        suffix_length = CryptoVarLength.BLAKE2_DIGEST + FieldLength.CONFIRM_CODE
        profile_pub_key, onion_pub_key = parse_profile_contact_identity(ser_cmd.command_bytes[:-suffix_length])
    except ValidationError as exc:
        raise SoftError('Error: Received invalid contact profile scope') from exc

    if not contact_list.has_onion_pub_key(onion_pub_key, profile_pub_key):
        raise SoftError(f"Error: Unknown address '{onion_pub_key.short_address}'.", clear_before=True)

    contact     = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    window_uid  = WindowUID.for_contact(contact)
    contact_win = window_list.get_or_create_window(window_uid)

    if not contact.uses_psk():
        raise SoftError(f"Error: Contact '{contact.nick.value}' does not use PSK.", window=contact_win)
    if not key_store.has_keyset(onion_pub_key, profile_pub_key):
        raise SoftError(f"Error: Receiver has no keyset for '{contact.nick.value}'.", window=contact_win)

    identifier = ser_cmd.command_bytes[-suffix_length:-FieldLength.CONFIRM_CODE]
    if key_store.get_psk_identifier(onion_pub_key, profile_pub_key) != identifier:
        raise SoftError('Error: PSK import request does not match the installed keyset.', window=contact_win)

    code = ConfirmationCode(ser_cmd.command_bytes[-FieldLength.CONFIRM_CODE:])
    if key_store.has_rx_mk(onion_pub_key, profile_pub_key):
        contact_win.pending_psk_confirmation = None
        window_list.sys_msg_win.add_new_system_message(
            ts, f"Contact PSK for '{contact.nick.value}' has already been installed.")
        contact_win.add_new_system_message(ts, f'Confirmation code (to Transmitter): {code.hr_code}')
        window_list.set_active_rx_window(window_uid)
        return

    # Retain only this keyset's latest request until the worker saves its incoming PSK.
    contact_win.pending_psk_confirmation = (identifier, code)
    window_list.sys_msg_win.add_new_system_message(ts, 'Contact PSK import is required.')
    window_list.set_active_rx_window(window_uid)
    queues.receiver_contact_psk_imports.put(window_uid.raw_bytes)
    raise SoftError('PSK import requires the Receiver GUI file picker.', output=False)


def key_ex_psk_reset(ser_cmd      : 'SerializedCommand',
                     ts           : datetime,
                     window_list  : 'WindowList',
                     contact_list : 'ContactList',
                     key_store    : 'KeyStore',
                     ) -> None:
    """Clear an existing PSK contact's keys and return it to pending import."""
    try:
        profile_pub_key, onion_pub_key = parse_profile_contact_identity(ser_cmd.command_bytes)
    except ValidationError as exc:
        raise SoftError('Error: Received invalid contact profile scope') from exc

    try:
        contact = contact_list.get_contact_by_pub_key(onion_pub_key, profile_pub_key)
    except KeyError:
        raise SoftError(f"Error: Unknown address '{onion_pub_key.short_address}'.")

    window_uid  = WindowUID.for_contact(contact)
    contact_win = window_list.get_or_create_window(window_uid)
    if not contact.uses_psk():
        raise SoftError(f"Error: Contact '{contact.nick.value}' does not use PSK.", window=contact_win)

    key_store.remove_keyset(onion_pub_key, profile_pub_key)
    contact_win.pending_psk_confirmation = None
    contact.kex_status = KexStatus.PSK_NO_RX_PSK
    contact_list.store_contacts()

    window_list.sys_msg_win.add_new_system_message(
        ts, f'Reset PSK keys for {contact.nick.value}. Waiting for replacement PSK material.')
