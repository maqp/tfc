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

import fcntl
import json
import os

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import TYPE_CHECKING

from src.backend.relay.entities import RelayMigrationResponse
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.exceptions import ValidationError
from src.common.statics import DBName, ProgramID, RelayLimits
from src.common.utils.validators import validate_onion_addr, validate_type
from src.database.database import profile_buffer_database_name, TFCBufferKeyDatabase
from src.database.size_limits import DATABASE_ENCRYPTION_OVERHEAD

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey


class RelayMigrationInbox:
    """\
    Keep validated responses under the profile that fetched them.

    The client commits a response here before it can acknowledge the remote
    batch. Relay's GUI process can later match it to the original request
    and save it in that profile's response cache. Until that happens, the
    inbox keeps the responder, original source, and receiving profile even
    when the matching request or its confirmation code is unavailable.

    Lock each read-modify-write across processes. Treat a retransmission of
    the same response as the same record and preserve its first timestamp.
    """

    def __init__(self,
                 buffer_key      : 'BufferKey',
                 program_id      : ProgramID,
                 profile_pub_key : 'OnionPublicKeyProfile',
                 ) -> None:
        """Bind the inbox to the receiving profile and its BufferKey."""
        name = profile_buffer_database_name(DBName.RELAY_MIGRATION_INBOX, profile_pub_key)

        self.__database        = TFCBufferKeyDatabase(name, buffer_key, program_id)
        self.__profile_address = profile_pub_key.onion_address

    def store(self, response: RelayMigrationResponse) -> RelayMigrationResponse:
        """Commit a response before the client can acknowledge its batch."""
        if response.profile_address != self.__profile_address:
            raise ValidationError('Migration response belonged to another inbox profile.')
        with self._lock() as directory:
            responses = self._load()
            key       = self._identity(response)
            if key in responses:
                os.fsync(directory)
                return responses[key]
            if len(responses) >= RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE:
                raise ValidationError('Relay migration inbox is full.')
            responses[key] = response
            self._store(responses)
        return response

    def responses(self) -> list[RelayMigrationResponse]:
        """Restore responses awaiting matching or promotion to the response cache."""
        with self._lock():
            return list(self._load().values())

    def discard(self, response: RelayMigrationResponse) -> None:
        """Retire a record after its response is saved or definitively rejected."""
        with self._lock():
            responses = self._load()
            if responses.pop(self._identity(response), None) is not None:
                self._store(responses)

    @contextmanager
    def _lock(self) -> Iterator[int]:
        """Serialize inbox operations in the client and GUI processes."""
        descriptor = os.open(self.__database.database_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield descriptor
        finally:
            os.close(descriptor)

    @staticmethod
    def _identity(response: RelayMigrationResponse) -> tuple[str, str, str]:
        """Identify one response on this receiving profile independently of download time."""
        return response.contact_address, response.source_address, response.new_address

    def _load(self) -> dict[tuple[str, str, str], RelayMigrationResponse]:
        """Read the authenticated inbox while its directory lock is held."""
        if not os.path.isfile(self.__database.path_to_db) and not os.path.isfile(self.__database.path_to_temp_db):
            return {}
        # Each row contains three 56-byte ASCII addresses, an ISO timestamp, and JSON syntax.
        max_bytes = 256 * RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE + DATABASE_ENCRYPTION_OVERHEAD
        try:
            records = json.loads(self.__database.load_database(max_bytes=max_bytes).decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValidationError('Relay migration inbox contained invalid JSON.') from error
        if not isinstance(records, list) or len(records) > RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE:
            raise ValidationError('Relay migration inbox contained an invalid record list.')

        responses: dict[tuple[str, str, str], RelayMigrationResponse] = {}
        for row in records:
            if not isinstance(row, list) or len(row) != 4 or any(not isinstance(field, str) for field in row):
                raise ValidationError('Relay migration inbox contained an invalid response.')
            contact, source, destination, timestamp_text = row
            for address in (contact, source, destination):
                validate_onion_addr(address)
            if source == destination or self.__profile_address not in (source, destination):
                raise ValidationError('Relay migration inbox contained a response for another route.')
            try:
                timestamp = datetime.fromisoformat(timestamp_text)
            except ValueError as error:
                raise ValidationError('Relay migration inbox contained an invalid timestamp.') from error
            if timestamp.isoformat() != timestamp_text:
                raise ValidationError('Relay migration inbox timestamp did not match the saved ISO format.')

            response = RelayMigrationResponse(timestamp, contact, destination, self.__profile_address,
                                              source_address=source)
            key = self._identity(response)
            if key in responses:
                raise ValidationError('Relay migration inbox contained a duplicate response.')
            responses[key] = response
        return responses

    def _store(self, responses: dict[tuple[str, str, str], RelayMigrationResponse]) -> None:
        """Write the complete inbox atomically while its directory lock is held."""
        rows = [[*key, response.timestamp.isoformat()] for key, response in responses.items()]
        self.__database.store_database(json.dumps(rows, separators=(',', ':')).encode())


class RelayMigrationResponses:
    """Store one profile's responses, dismissals, and local confirmation codes.

    Keep codes before replies arrive so a Relay restart does not lose the code
    needed for a later response. Keep bounded records and save before changing
    memory.
    """

    def __init__(self,
                 buffer_key      : 'BufferKey',
                 program_id      : ProgramID,
                 profile_pub_key : 'OnionPublicKeyProfile',
                 ) -> None:
        """Load the profile's encrypted responses or create an empty cache."""
        database_name = profile_buffer_database_name(DBName.RELAY_MIGRATION_RESPONSES, profile_pub_key)

        self.__database        = TFCBufferKeyDatabase(database_name, buffer_key, program_id)
        self.__profile_address = profile_pub_key.onion_address
        self.inbox             = RelayMigrationInbox(buffer_key, program_id, profile_pub_key)

        self.__responses           : dict[str, RelayMigrationResponse]                = {}
        self.__confirmation_codes  : dict[str, tuple[str, ConfirmationCodeMigration]] = {}
        self.__dismissed_responses : dict[tuple[str, str], None]                      = {}

        if os.path.isfile(self.__database.path_to_db):
            self._load_responses()
        else:
            self._store_responses(self.__responses, self.__confirmation_codes, self.__dismissed_responses)

    def add_migration_response(self, response: RelayMigrationResponse) -> None:
        """Persist the newest response for this profile and contact."""
        validate_type('response',  response,           RelayMigrationResponse)
        validate_type('timestamp', response.timestamp, datetime)
        self._validate_addresses(response.contact_address, response.new_address)
        if response.profile_address != self.__profile_address:
            raise ValidationError('Migration response belonged to another profile.')
        if response.confirmation_code is not None:
            validate_type('confirmation_code', response.confirmation_code, ConfirmationCodeMigration)

        responses = self.__responses.copy()
        responses.pop(response.contact_address, None)
        responses[response.contact_address] = response
        while len(responses) > RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE:
            responses.pop(next(iter(responses)))

        self._store_responses(responses, self.__confirmation_codes, self.__dismissed_responses)
        self.__responses = responses

    def add_confirmation_code(self,
                               contact_address : str,
                               new_address     : str,
                               code            : ConfirmationCodeMigration,
                               ) -> None:
        """Save a local code for matching replies received after a restart."""
        self._validate_addresses(contact_address, new_address)
        if new_address == self.__profile_address:
            raise ValidationError('Migration confirmation code required a different new profile.')
        validate_type('code', code, ConfirmationCodeMigration)
        if self.__confirmation_codes.get(contact_address) == (new_address, code):
            return

        codes = self.__confirmation_codes.copy()
        codes.pop(contact_address, None)
        codes[contact_address] = new_address, code
        while len(codes) > RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE:
            codes.pop(next(iter(codes)))

        self._store_responses(self.__responses, codes, self.__dismissed_responses)
        self.__confirmation_codes = codes

    def reopen_migration_response(self, contact_address: str, new_address: str) -> None:
        """Accept a response again after Transmitter sends the same migration request."""
        identity = contact_address, new_address
        if identity not in self.__dismissed_responses:
            return

        dismissed = self.__dismissed_responses.copy()
        dismissed.pop(identity)
        self._store_responses(self.__responses, self.__confirmation_codes, dismissed)
        self.__dismissed_responses = dismissed

    def remove_migration_response(self,
                                  contact_address : str,
                                  *,
                                  completed       : bool = False,
                                  ) -> bool:
        """Dismiss the reply across redeliveries and release its code on completion."""
        validate_type('contact_address', contact_address, str)
        validate_onion_addr(contact_address)
        if (contact_address not in self.__responses
                and (not completed or contact_address not in self.__confirmation_codes)):
            return False

        responses = self.__responses.copy()
        codes     = self.__confirmation_codes.copy()
        dismissed = self.__dismissed_responses.copy()

        response = responses.pop(contact_address, None)
        code     = codes.pop(contact_address, None) if completed else None

        if response is not None:
            dismissed[(contact_address, response.new_address)] = None
        if code is not None:
            dismissed[(contact_address, code[0])] = None
        while len(dismissed) > RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE:
            dismissed.pop(next(iter(dismissed)))

        self._store_responses(responses, codes, dismissed)
        self.__responses           = responses
        self.__confirmation_codes  = codes
        self.__dismissed_responses = dismissed
        return True

    def is_migration_response_dismissed(self, response: RelayMigrationResponse) -> bool:
        """Check whether this profile already dismissed the contact's reply to this destination."""
        return (response.contact_address, response.new_address) in self.__dismissed_responses

    def get_list_of_migration_responses(self) -> list[RelayMigrationResponse]:
        """Return saved responses from oldest to newest."""
        return list(self.__responses.values())

    def get_confirmation_codes(self) -> list[tuple[str, str, ConfirmationCodeMigration]]:
        """Return local contact, destination, and code associations."""
        return [(contact, new_address, code)
                for contact, (new_address, code) in self.__confirmation_codes.items()]

    def _store_responses(self,
                         responses : dict[str, RelayMigrationResponse],
                         codes     : dict[str, tuple[str, ConfirmationCodeMigration]],
                         dismissed : dict[tuple[str, str], None],
                         ) -> None:
        """Atomically save responses, dismissals, and local codes."""
        payload: dict[str, object] = {
            'responses': [
                {'timestamp'         : response.timestamp.isoformat(),
                 'contact_address'   : response.contact_address,
                 'new_address'       : response.new_address,
                 'confirmation_code' : (response.confirmation_code.hr_code
                                        if response.confirmation_code is not None else None)}
                for response in responses.values()
            ],
            'confirmation_codes': [
                {'contact_address' : contact,
                 'new_address'     : new_address,
                 'code'            : code.hr_code}
                for contact, (new_address, code) in codes.items()
            ],
        }
        if dismissed:
            payload['dismissed_responses'] = list(dismissed)
        data = json.dumps(payload, allow_nan=False, separators=(',', ':')).encode()
        self.__database.store_database(data)

    def _load_responses(self) -> None:
        """Validate and load encrypted responses, dismissals, and local code associations."""
        try:
            payload = json.loads(self.__database.load_database().decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValidationError('Relay migration-response database contained invalid JSON.') from error
        required_fields = {'responses', 'confirmation_codes'}
        if not isinstance(payload, dict) or set(payload) - {'dismissed_responses'} != required_fields:
            raise ValidationError('Relay migration-response database had an invalid layout.')

        records      = payload['responses']
        code_records = payload['confirmation_codes']
        dismissals   = payload.get('dismissed_responses', [])
        for entries in (records, code_records, dismissals):
            if not isinstance(entries, list) or len(entries) > RelayLimits.MIGRATION_RESPONSE_CACHE_SIZE:
                raise ValidationError('Relay migration-response database had an invalid record list.')

        responses: dict[str, RelayMigrationResponse] = {}
        for record in records:
            if (not isinstance(record, dict)
                    or set(record) != {'timestamp', 'contact_address', 'new_address', 'confirmation_code'}):
                raise ValidationError('Relay migration-response database contained an invalid response.')
            timestamp_value = record['timestamp']
            validate_type('timestamp', timestamp_value, str)
            try:
                timestamp = datetime.fromisoformat(timestamp_value)
            except ValueError as error:
                raise ValidationError('Relay migration-response database had an invalid timestamp.') from error
            if timestamp.isoformat() != timestamp_value:
                raise ValidationError('Relay migration-response database timestamp did not match the saved ISO format.')

            contact = record['contact_address']
            new     = record['new_address']
            self._validate_addresses(contact, new)
            if contact in responses:
                raise ValidationError('Relay migration-response database contained a duplicate contact.')
            code = None if record['confirmation_code'] is None else self._decode_code(record['confirmation_code'])
            responses[contact] = RelayMigrationResponse(timestamp, contact, new, self.__profile_address, code)

        codes: dict[str, tuple[str, ConfirmationCodeMigration]] = {}
        for record in code_records:
            if not isinstance(record, dict) or set(record) != {'contact_address', 'new_address', 'code'}:
                raise ValidationError('Relay migration-response database contained an invalid code record.')
            contact = record['contact_address']
            new     = record['new_address']
            self._validate_addresses(contact, new)
            if new == self.__profile_address:
                raise ValidationError('Migration confirmation code required a different new profile.')
            if contact in codes:
                raise ValidationError('Relay migration-response database contained a duplicate code contact.')
            codes[contact] = new, self._decode_code(record['code'])

        dismissed: dict[tuple[str, str], None] = {}
        for record in dismissals:
            if not isinstance(record, list) or len(record) != 2:
                raise ValidationError('Relay migration-response database contained an invalid dismissal.')
            contact, new = record
            self._validate_addresses(contact, new)
            if (contact, new) in dismissed:
                raise ValidationError('Relay migration-response database contained a duplicate dismissal.')
            dismissed[(contact, new)] = None

        self.__responses           = responses
        self.__confirmation_codes  = codes
        self.__dismissed_responses = dismissed

    @staticmethod
    def _validate_addresses(contact_address : str,
                           new_address      : str,
                           ) -> None:
        """Reject malformed contact and migration destination addresses."""
        validate_type('contact_address', contact_address, str)
        validate_type('new_address',     new_address,     str)
        validate_onion_addr(contact_address)
        validate_onion_addr(new_address)

    @staticmethod
    def _decode_code(value: str) -> ConfirmationCodeMigration:
        """Decode a three-digit lowercase hexadecimal code."""
        validate_type('confirmation_code', value, str)
        try:
            code = ConfirmationCodeMigration.from_hex(value)
        except ValueError as error:
            raise ValidationError('Relay migration-response database had an invalid code.') from error
        if code.hr_code != value:
            raise ValidationError('Relay migration-response code must use three lowercase hexadecimal digits.')
        return code
