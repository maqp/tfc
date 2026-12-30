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

import os

from collections.abc import Sequence
from typing import Optional as O, TYPE_CHECKING

from src.common.emoji_data import emoji_dict
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import DBName, FieldLength, ProgramID
from src.common.utils.encoding import bytes_to_int, int_to_bytes
from src.common.utils.strings import separate_header, split_byte_string
from src.database.database import TFCEncryptedDatabase

if TYPE_CHECKING:
    from src.database.db_masterkey import MasterKey


def _supported_emojis() -> frozenset[str]:
    """Collect every bundled generic emoji and complete variant sequence."""
    emojis: set[str] = set()
    for category in emoji_dict.values():
        for variants in category.values():
            emojis.update(variants)
    return frozenset(emojis)


EMOJI_ENCODING         = 'utf-32-be'
SUPPORTED_EMOJIS       = _supported_emojis()
EMOJI_CAPACITY         = len(SUPPORTED_EMOJIS)
EMOJI_FIELD_LENGTH     = max(len(emoji.encode(EMOJI_ENCODING)) for emoji in SUPPORTED_EMOJIS)
EMOJI_PLAINTEXT_LENGTH = FieldLength.ENCODED_INTEGER + EMOJI_CAPACITY * EMOJI_FIELD_LENGTH


def _validate_favorites(favorites: Sequence[str]) -> None:
    """Require unique bundled emoji sequences within the padded capacity."""
    if len(favorites) > EMOJI_CAPACITY:
        raise ValidationError('Emoji favorites exceeded the database capacity.')

    seen: set[str] = set()
    for emoji in favorites:
        if not isinstance(emoji, str) or emoji not in SUPPORTED_EMOJIS:
            raise ValidationError('Favorite was not a supported emoji sequence.')
        if emoji in seen:
            raise ValidationError('Emoji favorites contained a duplicate sequence.')
        seen.add(emoji)


def _serialize_favorites(favorites: Sequence[str]) -> bytes:
    """Encode validated favorites in order and zero-pad the full catalog capacity."""
    records = [emoji.encode(EMOJI_ENCODING).ljust(EMOJI_FIELD_LENGTH, b'\x00') for emoji in favorites]
    padding = bytes((EMOJI_CAPACITY - len(favorites)) * EMOJI_FIELD_LENGTH)
    return int_to_bytes(len(favorites)) + b''.join(records) + padding


class EmojiFavorites:
    """Store ordered favorites in a fixed-size, master-key-encrypted database.

    The plaintext starts with the favorite count, followed by fixed-width
    BOM-free UTF-32 fields. Record order is display order. Zero-filled unused
    fields hide the number of favorites through the encrypted file's size.
    """

    def __init__(self, master_key: 'MasterKey', program_id: ProgramID) -> None:
        """Load saved favorites or create an encrypted, fully padded empty database."""
        self.__database = TFCEncryptedDatabase(DBName.EMOJI_FAVORITES, master_key, program_id)
        self.__favorites: tuple[str, ...] = ()

        if os.path.isfile(self.path_to_db):
            self.__load_favorites()
        else:
            self.__database.store_database(self.serialize())

    @property
    def path_to_db(self) -> str:
        """Return the encrypted favorites database path."""
        return self.__database.path_to_db

    def get_favorites(self) -> list[str]:
        """Return a copy of the favorites in their saved display order."""
        return list(self.__favorites)

    def set_favorites(self, favorites: list[str]) -> None:
        """Validate and persist a complete ordered list before replacing saved state."""
        if not isinstance(favorites, list):
            raise ValidationError('Emoji favorites must be provided as a list.')
        _validate_favorites(favorites)

        saved = tuple(favorites)
        self.__database.store_database(_serialize_favorites(saved))
        self.__favorites = saved

    def serialize(self) -> bytes:
        """Return the count header, ordered emoji fields, and fixed-capacity padding."""
        return _serialize_favorites(self.__favorites)

    def __load_favorites(self) -> None:
        """Reject malformed records or padding before restoring the saved order."""
        plaintext = self.__database.load_database()
        if len(plaintext) != EMOJI_PLAINTEXT_LENGTH:
            raise CriticalError('Invalid emoji favorites database length.')

        count_bytes, fields = separate_header(plaintext, FieldLength.ENCODED_INTEGER)
        count               = bytes_to_int(count_bytes)
        if count > EMOJI_CAPACITY:
            raise CriticalError('Invalid emoji favorites database count.')

        favorite_data, padding = separate_header(fields, count * EMOJI_FIELD_LENGTH)
        if any(padding):
            raise CriticalError('Emoji favorites database contained nonzero unused padding.')

        records = split_byte_string(favorite_data, item_len=EMOJI_FIELD_LENGTH)
        try:
            # Trailing NUL code points are field padding, never part of an emoji.
            favorites = [record.decode(EMOJI_ENCODING).rstrip('\x00') for record in records]
            _validate_favorites(favorites)
        except (UnicodeDecodeError, ValidationError) as exc:
            raise CriticalError('Invalid emoji favorites database record.') from exc

        self.__favorites = tuple(favorites)

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Encrypt the padded favorites snapshot under the replacement master key."""
        self.__database.rekey_to_temp_db(new_master_key, data_to_write=self.serialize(), migration_id=migration_id)

    def migrate_to_rekeyed_db(self) -> None:
        """Atomically activate the rekeyed favorites database."""
        self.__database.migrate_to_rekeyed_db()
