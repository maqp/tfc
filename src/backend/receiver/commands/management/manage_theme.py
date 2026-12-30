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

from typing import TYPE_CHECKING

from src.common.exceptions import SoftError
from src.common.utils.validators import validate_bytes
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility

if TYPE_CHECKING:
    from src.common.entities.serialized_command import SerializedCommand
    from src.common.queues import RxQueue


def set_accent_color(command: 'SerializedCommand', queues: 'RxQueue') -> None:
    """Queue a GUI accent color update from an encrypted Receiver command."""
    color_bytes = command.command_bytes
    validate_bytes(color_bytes, is_length=7)
    try:
        color = color_bytes.decode('ascii')
    except UnicodeDecodeError as exc:
        raise SoftError('Invalid accent color command.', output=False) from exc

    hex_color = color.lstrip('#')
    if (not color.startswith('#')
            or len(hex_color) != 6
            or any(character not in '0123456789abcdefABCDEF' for character in hex_color)):
        raise SoftError('Invalid accent color command.', output=False)

    queues.receiver_gui_accent_colors.put(f'#{hex_color.lower()}')


def set_contact_address_scope(command: 'SerializedCommand', queues: 'RxQueue') -> None:
    """Queue a contact-account display scope from an encrypted Receiver command."""
    scope_bytes = command.command_bytes
    validate_bytes(scope_bytes, min_length=1, max_length=19)
    try:
        scope = scope_bytes.decode('ascii')
    except UnicodeDecodeError as exc:
        raise SoftError('Invalid contact address scope command.', output=False) from exc

    if not SecondaryIdentifierVisibility.is_valid(scope):
        raise SoftError('Invalid contact address scope command.', output=False)

    queues.receiver_gui_contact_address_scopes.put(scope)


def set_group_id_scope(command: 'SerializedCommand', queues: 'RxQueue') -> None:
    """Queue a group-ID display scope from an encrypted Receiver command."""
    scope_bytes = command.command_bytes
    validate_bytes(scope_bytes, min_length=1, max_length=19)
    try:
        scope = scope_bytes.decode('ascii')
    except UnicodeDecodeError as exc:
        raise SoftError('Invalid group ID scope command.', output=False) from exc

    if not SecondaryIdentifierVisibility.is_valid(scope):
        raise SoftError('Invalid group ID scope command.', output=False)

    queues.receiver_gui_group_id_scopes.put(scope)


def set_profile_address_scope(command: 'SerializedCommand', queues: 'RxQueue') -> None:
    """Queue a profile-account display scope from an encrypted Receiver command."""
    scope_bytes = command.command_bytes
    validate_bytes(scope_bytes, min_length=1, max_length=12)
    try:
        scope = scope_bytes.decode('ascii')
    except UnicodeDecodeError as exc:
        raise SoftError('Invalid profile address scope command.', output=False) from exc

    if not ProfileAddressVisibility.is_valid(scope):
        raise SoftError('Invalid profile address scope command.', output=False)

    queues.receiver_gui_profile_address_scopes.put(scope)
