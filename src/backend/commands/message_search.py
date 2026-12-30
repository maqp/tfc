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

from dataclasses import dataclass
from typing import Self

from src.common.entities.serialized_command import SerializedCommand
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, RxCommand
from src.common.utils.validators import validate_bytes


@dataclass(frozen=True, slots=True)
class MessageSearchCommand:
    """Carry one conversation's full search query in the encrypted command path."""

    window_uid      : WindowUID
    query           : str
    include_history : bool

    def __post_init__(self) -> None:
        """Validate the scoped conversation, history flag, and UTF-8 query."""
        if not isinstance(self.window_uid, WindowUID):
            raise ValidationError('Message search had an invalid conversation ID.')
        validate_bytes(self.window_uid.raw_bytes, is_length=CryptoVarLength.BLAKE2_DIGEST)
        if not isinstance(self.query, str) or not isinstance(self.include_history, bool):
            raise ValidationError('Message search had invalid query fields.')
        try:
            self.query.encode()
        except UnicodeEncodeError as error:
            raise ValidationError('Message search query was not valid UTF-8.') from error

    def to_serialized_command(self) -> SerializedCommand:
        """Encode scope and history flag before the complete UTF-8 query."""
        payload = self.window_uid.raw_bytes + bytes([self.include_history]) + self.query.encode()
        return SerializedCommand(RxCommand.LOG_SEARCH, payload)

    @classmethod
    def from_serialized_command(cls, command: SerializedCommand) -> Self:
        """Decode and validate the decrypted message-search command payload."""
        payload    = command.command_bytes
        uid_length = CryptoVarLength.BLAKE2_DIGEST
        validate_bytes(payload, min_length=uid_length + 1)
        history_flag = payload[uid_length]
        if history_flag not in (0, 1):
            raise ValidationError('Message search had an invalid history flag.')
        try:
            query = payload[uid_length + 1:].decode()
        except UnicodeDecodeError as error:
            raise ValidationError('Message search query was not valid UTF-8.') from error
        return cls(WindowUID(payload[:uid_length]), query, bool(history_flag))
