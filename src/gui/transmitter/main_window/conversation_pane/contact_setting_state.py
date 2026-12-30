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

from collections.abc import Iterable
from typing import Literal, TypeAlias

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.statics import FileReceptionMode, TxCommand


FILE_RECEPTION_COMMAND_MODES = {
    'on':     FileReceptionMode.ACCEPT_AUTOMATICALLY,
    'manual': FileReceptionMode.ACCEPT_MANUALLY,
    'off':    FileReceptionMode.REJECT_AUTOMATICALLY,
}

ContactSettingAttribute: TypeAlias = Literal['file_reception', 'log_messages', 'notifications']

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                       Backend setting snapshots                           │
# └───────────────────────────────────────────────────────────────────────────┘


def contact_setting_enabled(command_name: str, contact: ContactDisplay) -> bool | FileReceptionMode:
    """Return one contact's value for a validated setting command."""
    if command_name == TxCommand.LOGGING: return contact.log_messages
    if command_name == TxCommand.STORE:   return contact.file_reception
    if command_name == TxCommand.NOTIFY:  return contact.notifications
    raise KeyError(command_name)


def group_setting_enabled(command_name: str, group: GroupDisplay) -> bool:
    """Return one group's value for a validated group-compatible command."""
    if command_name == TxCommand.LOGGING: return group.log_messages
    if command_name == TxCommand.NOTIFY:  return group.notifications
    raise KeyError(command_name)


def contact_setting_values(command_name : str,
                           contacts     : Iterable[ContactDisplay],
                           groups       : Iterable[GroupDisplay],
                           ) -> list[bool | FileReceptionMode]:
    """Return all values affected by an ``all`` variant of the command."""
    values = [contact_setting_enabled(command_name, contact) for contact in contacts]
    if command_name != TxCommand.STORE:
        values.extend(group_setting_enabled(command_name, group) for group in groups)
    return values
