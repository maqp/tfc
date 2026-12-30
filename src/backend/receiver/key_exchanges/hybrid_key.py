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
from typing import Optional as O, Protocol, TYPE_CHECKING

from src.backend.receiver.commands.profile_contact import parse_profile_contact_keyset, ParsedProfileContactKeyset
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


class HybridMessageWindow(Protocol):
    """Message-window operations required to report hybrid key installation."""

    def add_new_system_message(self,
                               timestamp   : datetime,
                               msg_content : str,
                               ) -> None:
        """Append one system message."""


class HybridWindowList(Protocol):
    """Receiver window operations required after contact-key installation."""

    @property
    def sys_msg_win(self) -> HybridMessageWindow:
        """Return the Receiver system-message window."""

    def get_or_create_window(self, window_uid: WindowUID) -> HybridMessageWindow:
        """Return the profile-bound contact window."""

    def set_active_rx_window(self, window_uid: WindowUID) -> None:
        """Select the contact window associated with the installed keyset."""


def key_ex_hybrid(ser_cmd      : 'SerializedCommand',
                  timestamp    : datetime,
                  window_list  : HybridWindowList,
                  contact_list : 'ContactList',
                  settings     : 'Settings',
                  key_store    : 'KeyStore',
                  queues       : O['RxQueue'] = None,
                  ) -> None:
    """Install hybrid-derived contact keys delivered by Transmitter.

    Transmitter performs the MLKEM1024-X448 exchange, validates the manually
    entered public-key material, and derives four directional symmetric keys.
    Receiver does not receive either endpoint's ML-KEM or X448 private material
    and must not repeat the hybrid derivation. Instead, the local-key channel
    authenticates this profile-bound key delivery from Transmitter.

    Receiver deliberately stores zero fingerprints because it cannot independently
    authenticate the public keys compared on Transmitter. It selects the owning
    profile and displays the contact confirmation code only after both contact and
    keyset installation succeed.
    """
    delivered_keyset, confirmation_code = parse_delivered_hybrid_keyset(ser_cmd)

    install_delivered_hybrid_keyset(contact_list, settings, key_store, delivered_keyset)
    report_hybrid_key_installation(timestamp, window_list, contact_list, queues, delivered_keyset, confirmation_code)


def parse_delivered_hybrid_keyset(ser_cmd: 'SerializedCommand') -> tuple[ParsedProfileContactKeyset, ConfirmationCode]:
    """Parse a complete hybrid key-delivery command and its confirmation code."""
    try:
        delivered = parse_profile_contact_keyset(ser_cmd.command_bytes[:-FieldLength.CONFIRM_CODE])
    except ValidationError as error:
        raise SoftError('Error: Received invalid contact key-delivery payload') from error
    return delivered, ConfirmationCode(ser_cmd.command_bytes[-FieldLength.CONFIRM_CODE:])


def install_delivered_hybrid_keyset(contact_list : 'ContactList',
                                    settings     : 'Settings',
                                    key_store    : 'KeyStore',
                                    delivered    : ParsedProfileContactKeyset,
                                    ) -> None:
    """Commit contact metadata and directional keys as one recoverable pair."""
    with contact_key_update(contact_list, key_store):
        contact_list.add_contact(delivered.contact_pub_key,
                                 delivered.nick,
                                 FingerprintUser.generate_zero_fp(),
                                 FingerprintContact.generate_zero_fp(),
                                 KexStatus.NONE,
                                 settings.log_messages_by_default,
                                 settings.accept_files_by_default,
                                 settings.show_notifications_by_default,
                                 delivered.profile_pub_key)

        key_store.add_keyset(delivered.contact_pub_key,
                             delivered.tx_header_key,
                             delivered.tx_message_key,
                             delivered.rx_header_key,
                             delivered.rx_message_key,
                             delivered.profile_pub_key)


def report_hybrid_key_installation(timestamp    : datetime,
                                   window_list  : HybridWindowList,
                                   contact_list : 'ContactList',
                                   queues       : O['RxQueue'],
                                   delivered    : ParsedProfileContactKeyset,
                                   code         : ConfirmationCode,
                                   ) -> None:
    """Show successful installation and select its owning profile and contact."""
    contact = contact_list.get_contact_by_pub_key(delivered.contact_pub_key,
                                                  delivered.profile_pub_key)

    window_uid  = WindowUID.for_contact(contact)
    contact_win = window_list.get_or_create_window(window_uid)

    window_list.sys_msg_win.add_new_system_message(timestamp, f'Successfully added {delivered.nick}.')
    contact_win            .add_new_system_message(timestamp, f'Confirmation code (to Transmitter): {code.hr_code}')

    if queues is not None:
        queues.receiver_profile_selection.put(delivered.profile_pub_key.public_bytes_raw)
    window_list.set_active_rx_window(window_uid)
