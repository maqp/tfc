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

from src.common.exceptions import SoftError
from src.common.statics import FieldLength, FileReceptionMode, Separator, TFCSettingKey
from src.database.rekeying import contact_capacity_update

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_keys import KeyStore
    from src.database.db_settings import Settings
    from src.gui.receiver.backend_and_state.window_state import WindowList


def change_setting(ser_cmd      : 'SerializedCommand',
                   ts           : datetime,
                   window_list  : 'WindowList',
                   contact_list : 'ContactList',
                   group_list   : 'GroupList',
                   settings     : 'Settings',
                   key_store    : 'KeyStore',
                   gateway      : 'Gateway',
                   queues       : 'RxQueue',
                   ) -> None:
    """Change TFC setting."""
    try:
        setting_bytes, value_bytes = ser_cmd.command_bytes.split(Separator.US_BYTE)
        setting = setting_bytes.decode()
        if setting == TFCSettingKey.ACCEPT_FILES_BY_DEFAULT:
            if len(value_bytes) != FieldLength.ENCODED_BYTE:
                raise ValueError('Expected a one-byte file reception mode.')
            value = str(FileReceptionMode(value_bytes[0]))
        else:
            value = value_bytes.decode()
    except ValueError:
        raise SoftError('Error: Received invalid setting data.')

    if setting in settings.key_list:
        if setting == TFCSettingKey.MAX_NUMBER_OF_CONTACTS:
            # Include the in-memory change in interrupt handling before staging starts.
            try:
                settings.change_setting(setting, value, contact_list, group_list, store=False)
                with contact_capacity_update(settings, contact_list, key_store):
                    settings.store_settings()
                    contact_list.store_contacts()
                    key_store.store_keys()
            except KeyboardInterrupt as error:
                raise RuntimeError('Contact capacity update interrupted; restart Receiver for database recovery.') from error
        else:
            settings.change_setting(setting, value, contact_list, group_list)
    elif setting in gateway.settings.key_list:
        gateway.settings.change_setting(setting, value)
    else:
        raise SoftError(f"Error: Invalid setting '{setting}'.")

    if setting == TFCSettingKey.AUTOREPLAY_TIMES:
        queues.serial_replay_count.value = int(settings.autoreplay_times)

    if setting in (TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S, TFCSettingKey.DEAD_INTERFACE_PACKET_THLD):
        gateway.configure_serial_notifications(settings)

    if setting in ['max_number_of_group_members', 'max_number_of_groups']:
        group_list.store_groups()

    sys_msg_win = window_list.sys_msg_win
    sys_msg_win.add_new_system_message(ts, f"Changed setting '{setting}' to '{value}'.")
