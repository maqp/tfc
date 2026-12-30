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

if TYPE_CHECKING:
    from src.backend.receiver.payload_buffer import PayloadBuffer
    from src.common.entities.serialized_command import SerializedCommand


def authorize_file_import(ser_cmd: 'SerializedCommand', payload_buf: 'PayloadBuffer') -> None:
    """Authorize the file import token delivered in an encrypted command."""
    payload_buf.classify_import.authorize(ser_cmd.command_bytes)
