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

from datetime import datetime
from typing import TYPE_CHECKING

from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID, RelayLimits
from src.common.utils.validators import validate_onion_addr, validate_type
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey


class RelayMigrationRequests:
    """Store one profile's received migration requests in an encrypted cache.

    Keep the newest request for each existing address, in receipt order. Bound
    the cache and reject malformed stored records without repairing identities.
    """

    def __init__(self,
                 buffer_key      : 'BufferKey',
                 program_id      : ProgramID,
                 profile_pub_key : 'OnionPublicKeyProfile',
                 ) -> None:
        """Load the profile's migration requests or create an empty cache."""
        database_name = profile_buffer_database_name(DBName.RELAY_MIGRATION_REQUESTS, profile_pub_key)

        self.__database = TFCBufferKeyDatabase(database_name, buffer_key, program_id)

        self.__requests : dict[str, tuple[datetime, str]] = {}

        if os.path.isfile(self.__database.path_to_db):
            self._load_requests()
        else:
            self._store_requests(self.__requests)

    def add_migration_request(self,
                              timestamp        : datetime,
                              existing_address : str,
                              new_address      : str,
                              ) -> None:
        """Save the newest notice from an address before changing memory state."""
        validate_type('timestamp', timestamp, datetime)
        self._validate_addresses(existing_address, new_address)

        requests = self.__requests.copy()
        requests.pop(existing_address, None)
        requests[existing_address] = timestamp, new_address
        while len(requests) > RelayLimits.MIGRATION_REQUEST_CACHE_SIZE:
            requests.pop(next(iter(requests)))

        self._store_requests(requests)
        self.__requests = requests

    def remove_migration_request(self, existing_address: str) -> bool:
        """Persist dismissal before removing an address's notice from memory."""
        validate_type('existing_address', existing_address, str)
        validate_onion_addr(existing_address)
        if existing_address not in self.__requests:
            return False

        requests = self.__requests.copy()
        del requests[existing_address]
        self._store_requests(requests)
        self.__requests = requests
        return True

    def get_list_of_migration_requests(self) -> list[tuple[datetime, str, str]]:
        """Return saved notices from oldest to newest without changing identities."""
        return [(timestamp, existing_address, new_address)
                for existing_address, (timestamp, new_address) in self.__requests.items()]

    def _store_requests(self, requests: dict[str, tuple[datetime, str]]) -> None:
        """Atomically save ISO timestamps and addresses to encrypted storage."""
        payload = {'requests': [
            {'timestamp'        : timestamp.isoformat(),
             'existing_address' : existing_address,
             'new_address'      : new_address}
            for existing_address, (timestamp, new_address) in requests.items()
        ]}
        data = json.dumps(payload, allow_nan=False, separators=(',', ':')).encode()
        self.__database.store_database(data)

    def _load_requests(self) -> None:
        """Validate and load the encrypted migration-request records."""
        try:
            payload = json.loads(self.__database.load_database().decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValidationError('Relay migration-request database contained invalid JSON.') from error

        if not isinstance(payload, dict) or set(payload) != {'requests'}:
            raise ValidationError('Relay migration-request database had an invalid layout.')
        records = payload['requests']
        if not isinstance(records, list) or len(records) > RelayLimits.MIGRATION_REQUEST_CACHE_SIZE:
            raise ValidationError('Relay migration-request database had an invalid record list.')

        requests: dict[str, tuple[datetime, str]] = {}
        for record in records:
            if (not isinstance(record, dict)
                    or set(record) != {'timestamp', 'existing_address', 'new_address'}):
                raise ValidationError('Relay migration-request database contained an invalid record.')

            timestamp_value = record['timestamp']
            validate_type('timestamp', timestamp_value, str)
            try:
                timestamp = datetime.fromisoformat(timestamp_value)
            except ValueError as error:
                raise ValidationError('Relay migration-request database had an invalid timestamp.') from error
            if timestamp.isoformat() != timestamp_value:
                raise ValidationError('Relay migration-request database timestamp did not match the saved ISO format.')

            existing_address = record['existing_address']
            new_address      = record['new_address']
            self._validate_addresses(existing_address, new_address)
            if existing_address in requests:
                raise ValidationError('Relay migration-request database contained a duplicate address.')
            requests[existing_address] = timestamp, new_address

        self.__requests = requests

    @staticmethod
    def _validate_addresses(existing_address: str, new_address: str) -> None:
        """Require two distinct, valid addresses in their original spelling."""
        validate_type('existing_address', existing_address, str)
        validate_type('new_address',      new_address,      str)
        validate_onion_addr(existing_address)
        validate_onion_addr(new_address)
        if existing_address == new_address:
            raise ValidationError('Migration request required a different new address.')
