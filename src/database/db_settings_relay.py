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

import json
import os

from typing import Optional as O, TYPE_CHECKING

from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID, SettingLimitsInt, TFCSettingKey
from src.common.types_custom import BoolAllowContactRequests, IntAutoreplayTimes
from src.database.database import TFCBufferKeyDatabase

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import BufferKey


class RelaySettings:
    """Store Relay-owned, non-gateway settings under a Relay BufferKey.

    Gateway settings remain in ``db_settings_gateway.py`` because they must be
    recoverable as plaintext if the two serial endpoints become inconsistent.
    This database instead contains only runtime policy values that are safe to
    protect with the BufferKey delivered during Relay setup.
    """

    SETTING_KEYS = (
        TFCSettingKey.ALLOW_CONTACT_REQUESTS,
        TFCSettingKey.AUTOREPLAY_TIMES,
    )

    def __init__(self,
                 buffer_key : O['BufferKey']          = None,
                 program_id : ProgramID               = ProgramID.RP,
                 database   : O[TFCBufferKeyDatabase] = None,
                 ) -> None:
        """Create default state and optionally attach protected storage."""
        self.allow_contact_requests = BoolAllowContactRequests(True)
        self.autoreplay_times       = IntAutoreplayTimes(1)

        self.program_id = program_id
        self.key_list   = list(self.SETTING_KEYS)
        self.defaults   = self.to_dict()

        self.__databases : list[TFCBufferKeyDatabase] = []

        if database is not None:
            self.attach_database(database)
        elif buffer_key is not None:
            self.attach_buffer_key(buffer_key)

    def attach_buffer_key(self,
                          buffer_key    : 'BufferKey',
                          *,
                          prefer_memory : bool = False,
                          ) -> None:
        """Attach the shared Relay storage key to the global settings database."""
        database_name = DBName.RELAY_SETTINGS
        self.attach_database(TFCBufferKeyDatabase(database_name, buffer_key, self.program_id),
                             prefer_memory=prefer_memory)

    def attach_database(self,
                        database      : TFCBufferKeyDatabase,
                        *,
                        prefer_memory : bool = False,
                        ) -> None:
        """Attach an injected database and reconcile disk with in-memory state."""
        self._attach_databases([database], prefer_memory=prefer_memory)

    def _attach_databases(self,
                          databases     : list[TFCBufferKeyDatabase],
                          *,
                          prefer_memory : bool,
                          ) -> None:
        """Load a deterministic existing replica, then synchronize all replicas."""
        self.__databases = databases
        existing = [database for database in databases if os.path.isfile(database.path_to_db)]
        if existing and not prefer_memory:
            self._load_from_database(existing[0])
        if databases:
            self.store_settings()

    def to_dict(self) -> dict[str, bool | int]:
        """Return settings in their documented persistent order."""
        return {TFCSettingKey.ALLOW_CONTACT_REQUESTS : bool(self.allow_contact_requests),
                TFCSettingKey.AUTOREPLAY_TIMES       : int(self.autoreplay_times)}

    def apply(self,
              *,
              allow_contact_requests : bool,
              autoreplay_times       : int,
              ) -> None:
        """Validate and persist one complete Relay settings snapshot."""
        self._validate_bool(TFCSettingKey.ALLOW_CONTACT_REQUESTS, allow_contact_requests)
        self._validate_autoreplay_times(autoreplay_times)

        self.allow_contact_requests = BoolAllowContactRequests(allow_contact_requests)
        self.autoreplay_times       = IntAutoreplayTimes(autoreplay_times)
        self._store_if_attached()

    def set_allow_contact_requests(self, value: bool) -> None:
        """Set whether Relay accepts contact requests."""
        self._validate_bool(TFCSettingKey.ALLOW_CONTACT_REQUESTS, value)
        self.allow_contact_requests = BoolAllowContactRequests(value)
        self._store_if_attached()

    def set_autoreplay_times(self, value: int) -> None:
        """Set Relay's automatic replay count."""
        self._validate_autoreplay_times(value)
        self.autoreplay_times = IntAutoreplayTimes(value)
        self._store_if_attached()

    def store_settings(self) -> None:
        """Write a readable JSON record to every BufferKey-protected replica."""
        if not self.__databases:
            raise RuntimeError('Relay settings database is not attached.')
        plaintext = json.dumps(self.to_dict(), indent=4).encode()
        for database in self.__databases:
            database.store_database(plaintext)

    def _store_if_attached(self) -> None:
        """Persist a mutation once Relay has received a BufferKey."""
        if self.__databases:
            self.store_settings()

    def load_settings(self) -> None:
        """Load and strictly validate the protected JSON record."""
        if not self.__databases:
            raise RuntimeError('Relay settings database is not attached.')
        self._load_from_database(self.__databases[0])

    def _load_from_database(self, database: TFCBufferKeyDatabase) -> None:
        """Validate and load one saved replica without writing to it."""
        try:
            record = json.loads(database.load_database().decode())
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValidationError('Relay settings database was malformed.') from exc

        if not isinstance(record, dict) or set(record) != set(self.SETTING_KEYS):
            raise ValidationError('Relay settings database fields were invalid.')

        allow_contact_requests = record[TFCSettingKey.ALLOW_CONTACT_REQUESTS]
        autoreplay_times       = record[TFCSettingKey.AUTOREPLAY_TIMES]

        self._validate_bool(TFCSettingKey.ALLOW_CONTACT_REQUESTS, allow_contact_requests)
        self._validate_autoreplay_times(autoreplay_times)

        self.allow_contact_requests = BoolAllowContactRequests(allow_contact_requests)
        self.autoreplay_times       = IntAutoreplayTimes(autoreplay_times)

    @staticmethod
    def _validate_bool(key: str, value: object) -> None:
        """Require an actual JSON/Python boolean without integer coercion."""
        if not isinstance(value, bool):
            raise ValidationError(f"Relay setting '{key}' must be boolean.")

    @staticmethod
    def _validate_autoreplay_times(value: object) -> None:
        """Validate Relay's bounded integer replay count."""
        if (not isinstance(value, int)
                or isinstance(value, bool)
                or not SettingLimitsInt.AUTOREPLAY_TIMES_MIN
                       <= value
                       <= SettingLimitsInt.AUTOREPLAY_TIMES_MAX):
            raise ValidationError(
                f'Relay autoreplay count must be between '
                f'{SettingLimitsInt.AUTOREPLAY_TIMES_MIN} and '
                f'{SettingLimitsInt.AUTOREPLAY_TIMES_MAX}.')
