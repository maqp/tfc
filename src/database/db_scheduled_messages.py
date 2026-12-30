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

from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from time import time
from typing import Optional as O, TYPE_CHECKING
from uuid import UUID

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CryptoVarLength, DBName, FieldLength, ProgramID
from src.database.database import TFCEncryptedDatabase

if TYPE_CHECKING:
    from src.database.db_masterkey import MasterKey


SCHEDULED_MESSAGES_MAX_BYTES = 16 * 1024 * 1024

MAX_SEND_AT = 253402300799  # Last second representable by datetime in UTC.


@dataclass(frozen=True, slots=True)
class ScheduledMessage:
    """Keep one draft bound to its original profile and conversation."""

    schedule_id : UUID
    send_at     : int
    profile     : OnionPublicKeyProfile
    window_uid  : WindowUID
    text        : str = field(repr=False)


def validate_send_time(send_at: int) -> None:
    """Require a valid Unix second in the future for scheduling."""
    if not time() < send_at <= MAX_SEND_AT:
        raise ValidationError('Choose a future date and time.')


def _decode_message(record: object) -> tuple[ScheduledMessage, bool]:
    """Decode a record and report whether it used the old address format."""
    if not isinstance(record, dict):
        raise ValidationError('Invalid scheduled message fields.')

    common_fields        = {'id', 'send_at', 'profile', 'text'}
    uses_contact_address = record.keys() == common_fields | {'contact'}
    if not uses_contact_address and record.keys() != common_fields | {'window_uid'}:
        raise ValidationError('Invalid scheduled message fields.')

    schedule_id_text : object = record['id']
    send_at          : object = record['send_at']
    profile_address  : object = record['profile']
    text             : object = record['text']

    if (not isinstance(schedule_id_text, str)
            or not isinstance(send_at, int) or isinstance(send_at, bool) or not 0 < send_at <= MAX_SEND_AT
            or not isinstance(profile_address, str)
            or not isinstance(text, str) or not text.strip() or len(text) > FieldLength.MESSAGE_MAX_LEN):
        raise ValidationError('Invalid scheduled message.')

    schedule_id = UUID(hex=schedule_id_text)
    profile_key = OnionPublicKeyProfile.from_onion_address(profile_address)
    if schedule_id.hex != schedule_id_text or profile_key.onion_address != profile_address:
        raise ValidationError('Scheduled message ID or profile address did not match the stored format.')
    text.encode()  # Reject lone surrogates that cannot enter the normal UTF-8 send path.

    conversation_field       = 'contact' if uses_contact_address else 'window_uid'
    conversation_id : object = record[conversation_field]
    if not isinstance(conversation_id, str):
        raise ValidationError('Invalid scheduled conversation.')

    window_uid = _decode_conversation_id(profile_key, conversation_id, uses_contact_address=uses_contact_address)
    message    = ScheduledMessage(schedule_id, send_at, profile_key, window_uid, text)
    return message, uses_contact_address


def _decode_conversation_id(profile              : OnionPublicKeyProfile,
                            conversation_id      : str,
                            *,
                            uses_contact_address : bool,
                            ) -> WindowUID:
    """Read a window ID or derive it from a stored contact address."""
    if uses_contact_address:
        contact = OnionPublicKeyContact.from_onion_address(conversation_id)
        if contact.onion_address != conversation_id:
            raise ValidationError('Scheduled contact address did not match the stored format.')
        return WindowUID.for_profile_contact(profile, contact)

    raw_uid = b64decode(conversation_id, validate=True)
    if len(raw_uid) != CryptoVarLength.BLAKE2_DIGEST or b64encode(raw_uid).decode() != conversation_id:
        raise ValidationError('Invalid scheduled conversation ID.')
    return WindowUID(raw_uid)


class ScheduledMessages:
    """Store the complete Transmitter schedule as one authenticated ciphertext."""

    def __init__(self, master_key: 'MasterKey') -> None:
        """Load the persisted schedule or create an empty encrypted database."""
        self._database = TFCEncryptedDatabase(DBName.SCHEDULED_MESSAGES, master_key, ProgramID.TX)
        self._messages: dict[UUID, ScheduledMessage] = {}

        if os.path.isfile(self._database.path_to_db) or os.path.isfile(self._database.path_to_temp_db):
            self._load()
        else:
            self._store({})

    def _load(self) -> None:
        """Reject malformed or duplicate records before adopting the schedule."""
        try:
            plaintext = self._database.load_database(max_bytes=self._database.max_bytes)

            records: object = json.loads(plaintext.decode())
            if not isinstance(records, list):
                raise ValidationError('Invalid scheduled messages database.')

            messages: dict[UUID, ScheduledMessage] = {}
            needs_migration = False
            for record in records:
                message, uses_contact_address = _decode_message(record)
                if message.schedule_id in messages:
                    raise ValidationError('Duplicate scheduled message.')
                messages[message.schedule_id] = message
                needs_migration = needs_migration or uses_contact_address
        except (ValidationError, ValueError) as error:
            raise CriticalError('Invalid scheduled messages database.') from error

        if needs_migration:
            self._store(messages)
        else:
            self._messages = messages

    def _store(self, messages: dict[UUID, ScheduledMessage]) -> None:
        """Commit the complete encrypted schedule before replacing in-memory records."""
        plaintext = self._serialize(messages)
        if len(plaintext) > SCHEDULED_MESSAGES_MAX_BYTES:
            raise ValidationError('The scheduled messages database is full.')
        try:
            self._database.store_database(plaintext)
        except SystemExit as error:
            if not isinstance(error.__cause__, CriticalError):
                raise
            raise OSError('Writing the scheduled messages database failed.') from error
        self._messages = messages

    @staticmethod
    def _serialize(messages: dict[UUID, ScheduledMessage]) -> bytes:
        """Encode the schedule with the profile address and conversation ID."""
        records = [
            {'id'         : message.schedule_id.hex,
             'send_at'    : message.send_at,
             'profile'    : message.profile.onion_address,
             'window_uid' : b64encode(message.window_uid.raw_bytes).decode(),
             'text'       : message.text}
            for message in messages.values()
        ]
        return json.dumps(records, separators=(',', ':'), ensure_ascii=False).encode()

    def get(self, schedule_id: UUID) -> ScheduledMessage:
        """Return one record or report that it has already left the schedule."""
        try:
            return self._messages[schedule_id]
        except KeyError as error:
            raise ValidationError('This message is no longer scheduled.') from error

    def save(self, message: ScheduledMessage) -> None:
        """Persist a new or rescheduled message by identifier."""
        messages = self._messages.copy()
        messages[message.schedule_id] = message
        self._store(messages)

    def delete(self, schedule_id: UUID) -> None:
        """Persist removal of a scheduled message."""
        messages = self._messages.copy()
        del messages[schedule_id]
        self._store(messages)

    def next_send_at(self) -> O[int]:
        """Return the earliest scheduled Unix second, if any."""
        return min((message.send_at for message in self._messages.values()), default=None)

    def for_window(self, window_uid: WindowUID) -> tuple[ScheduledMessage, ...]:
        """Return a conversation's scheduled messages in send order."""
        messages = (message for message in self._messages.values() if message.window_uid == window_uid)
        return tuple(sorted(messages, key=lambda message: message.send_at))

    def has_for_window(self, window_uid: WindowUID) -> bool:
        """Return whether any scheduled message belongs to the conversation."""
        return any(message.window_uid == window_uid for message in self._messages.values())

    def due(self, now: float) -> list[ScheduledMessage]:
        """Return records whose absolute send times have arrived."""
        messages = (message for message in self._messages.values() if message.send_at <= now)
        return sorted(messages, key=lambda message: message.send_at)

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Stage the current schedule under the replacement master key."""
        self._database.rekey_to_temp_db(new_master_key, self._serialize(self._messages), migration_id=migration_id)
