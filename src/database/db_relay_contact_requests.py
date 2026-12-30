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
from src.common.utils.validators import validate_onion_addr
from src.database.database import TFCBufferKeyDatabase

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey


class RelayContactRequests:
    """Manage one profile's Relay contact requests and encrypted storage.

    Requests are stored from oldest to newest and keyed by the requesting
    address. Adding another request from the same address replaces the earlier
    request and moves it to the end. The cache retains at most
    `RelayLimits.CONTACT_REQUEST_CACHE_SIZE` requests.

    The database stores the timestamp, requesting address, and optional shared-
    contact sender for each request. Only the current JSON layout is accepted;
    malformed records are rejected instead of skipped or rewritten.
    """

    def __init__(self,
                 buffer_key      : 'BufferKey',
                 program_id      : ProgramID,
                 profile_pub_key : 'OnionPublicKeyProfile',
                 create          : bool = True,
                 ) -> None:
        """Load the profile's contact requests or create an empty database."""
        contact_request_database = TFCBufferKeyDatabase(
            f'{DBName.RELAY_CONTACT_REQUESTS}_{profile_pub_key.public_bytes_raw.hex()}',
            buffer_key,
            program_id,
        )

        self.__database : TFCBufferKeyDatabase            = contact_request_database
        self.__requests : dict[str, tuple[datetime, str]] = {}

        if os.path.isfile(self.__database.path_to_db):
            self._load_contact_requests()
        elif create:
            self.store_contact_requests()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Setters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def add_contact_request(self,
                            timestamp      : datetime,
                            address        : str,
                            source_address : str = '',
                            ) -> None:
        """Add a contact request and write changes to the database."""
        if not isinstance(timestamp, datetime):
            raise ValidationError('Relay contact-request timestamp was invalid.')

        self._validate_address(address)
        self._validate_source_address(source_address)

        self.__requests.pop(address, None)
        self.__requests[address] = timestamp, source_address

        while len(self.__requests) > RelayLimits.CONTACT_REQUEST_CACHE_SIZE:
            oldest_address = next(iter(self.__requests))
            self.__requests.pop(oldest_address)
        self.store_contact_requests()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Deleters                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_contact_request(self, address: str) -> bool:
        """Remove a contact request and return whether it existed."""
        self._validate_address(address)
        if self.__requests.pop(address, None) is None:
            return False

        self.store_contact_requests()
        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Getters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def get_list_of_contact_requests(self) -> list[tuple[datetime, str, str]]:
        """Return contact requests from oldest to newest."""
        return [
            (timestamp, address, source_address)
            for address, (timestamp, source_address) in self.__requests.items()
        ]

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Database Storage                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def store_contact_requests(self) -> None:
        """Write the contact requests to the encrypted database."""
        payload = {
            'requests': [
                {
                    'timestamp'      : timestamp.isoformat(),
                    'address'        : address,
                    'source_address' : source_address,
                }
                for address, (timestamp, source_address) in self.__requests.items()
            ],
        }
        data = json.dumps(payload,
                          allow_nan  = False,
                          separators = (',', ':')).encode()
        self.__database.store_database(data)

    def _load_contact_requests(self) -> None:
        """Load contact requests from the encrypted database."""
        try:
            payload = json.loads(self.__database.load_database().decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError('Relay contact-request database contained invalid JSON.') from exc

        if not isinstance(payload, dict) or set(payload) != {'requests'}:
            raise ValidationError('Relay contact-request database had an invalid layout.')

        records = payload['requests']
        if not isinstance(records, list):
            raise ValidationError('Relay contact-request database had an invalid record list.')
        if len(records) > RelayLimits.CONTACT_REQUEST_CACHE_SIZE:
            raise ValidationError('Relay contact-request database exceeded its maximum size.')

        loaded_requests: dict[str, tuple[datetime, str]] = {}
        for record in records:
            if (not isinstance(record, dict)
                    or set(record) != {'timestamp', 'address', 'source_address'}):
                raise ValidationError('Relay contact-request database contained an invalid record.')

            timestamp_value = record['timestamp']
            address_value   = record['address']
            source_value    = record['source_address']

            if (not isinstance(timestamp_value, str)
                    or not isinstance(address_value, str)
                    or not isinstance(source_value, str)):
                raise ValidationError('Relay contact-request database contained an invalid field.')

            try:
                timestamp = datetime.fromisoformat(timestamp_value)
            except ValueError as exc:
                raise ValidationError(
                    'Relay contact-request database contained an invalid timestamp.') from exc

            if timestamp.isoformat() != timestamp_value:
                raise ValidationError(
                    'Relay contact-request database timestamp did not match the saved ISO format.')

            self._validate_address(address_value)
            self._validate_source_address(source_value)

            if address_value in loaded_requests:
                raise ValidationError(
                    'Relay contact-request database contained a duplicate address.')

            loaded_requests[address_value] = timestamp, source_value

        self.__requests = loaded_requests

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Contact Request Validation                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _validate_address(address: str) -> None:
        """Validate a contact-request address without changing it."""
        if not isinstance(address, str):
            raise ValidationError('Relay contact-request address was not a string.')
        validate_onion_addr(address)

    @classmethod
    def _validate_source_address(cls, source_address: str) -> None:
        """Validate a shared-contact sender or the empty sentinel."""
        if not isinstance(source_address, str):
            raise ValidationError('Relay contact-request source address was not a string.')
        if source_address:
            cls._validate_address(source_address)
