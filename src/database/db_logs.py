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
import shutil
import struct
import subprocess
import sys
import textwrap
import time

from contextlib import nullcontext
from datetime import datetime, timedelta
from typing import IO, Iterator, Optional as O, TYPE_CHECKING

import nacl.exceptions

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.assembly_packet import MessageAssemblyPacket
from src.common.entities.group_id import GroupID
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.payload import MessagePayload
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import CriticalError, SoftError, ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DataDir, DBName, FieldLength, MessageFlags, MessageHeader, Origin, ProgramID, SpecialHandle, WindowType
from src.common.types_custom import BoolExportLog, BoolIsWhisperedMessage, BoolRekeyDB, BytesMessageID, BytesMsgDeleteAt, BytesMsgTimestamp, IntMsgToLoad
from src.common.utils.encoding import b58encode, bytes_to_int, bytes_to_timestamp
from src.common.utils.io import ensure_dir, get_working_dir, private_file_opener
from src.common.utils.strings import separate_header, separate_headers
from src.gui.receiver.backend_and_state.window_state import Message, SystemMessage

if TYPE_CHECKING:
    from src.common.entities.assembly_packet import AssemblyPacket
    from src.common.entities.contact import Contact
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_masterkey import MasterKey
    from src.database.db_settings import Settings


MessageLogDict             = dict[datetime, Message | SystemMessage]
MessageLogPayloadDict      = dict[tuple[WindowUID, Origin], MessagePayload]
MessageLogPayloadEntryDict = dict[tuple[WindowUID, Origin], list[bytes]]

# A real log entry has a nonzero origin header. Authenticate this reserved
# record to distinguish an intentional empty rewrite from an interrupted write.
EMPTY_LOG_ENTRY = bytes(CompoundFieldLength.LOG_ENTRY)


class MessageLog:
    """Flat encrypted message log with fixed-size ciphertext records."""

    def __init__(self,
                 master_key : 'MasterKey',
                 settings   : 'Settings'
                 ) -> None:
        """Open or initialize the encrypted message-log database."""
        self.settings   = settings
        self.master_key = master_key

        self._next_delete_at: O[int] = None

        ensure_dir(self.database_dir)
        self.check_for_temp_database()

        if not os.path.isfile(self.path_to_db):
            self._write_file(self.path_to_db, b'')

    def __iter__(self) -> Iterator[bytes]:
        """Iterate over decrypted log entries."""
        yield from self._iter_plaintext_entries(self.path_to_db)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            File Names and Paths                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def database_name(self) -> str:
        """Return the log database name."""
        return f'{self.settings.db_prefix}_{DBName.MESSAGE_LOG}'

    @property
    def database_dir(self) -> str:
        """Return the database directory."""
        return f'{get_working_dir()}/{DataDir.USER_DATA}'

    @property
    def path_to_db(self) -> str:
        """Return the path to the database."""
        return f'{self.database_dir}/{self.database_name}'

    @property
    def path_to_temp_db(self) -> str:
        """Return the path to the temporary database."""
        return f'{self.path_to_db}_temp'

    @property
    def path_to_rekey_db(self) -> str:
        """Return the path to the temporary rekey database."""
        return f'{self.path_to_db}_rekey'

    @property
    def path_to_prune_db(self) -> str:
        """Return a rewrite path that startup recovery never promotes."""
        return f'{self.path_to_db}_prune'

    @property
    def ciphertext_length(self) -> int:
        """Return the length of one encrypted log entry."""
        return CompoundFieldLength.ENC_LOG_ENTRY

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Storage                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _write_file(path_to_file : str,
                    data         : bytes,
                    mode         : str = 'wb+'
                    ) -> None:
        """Write data to file and flush it to disk."""
        with open(path_to_file, mode) as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def _iter_ciphertext_entries(self, path_to_file: str) -> Iterator[bytes]:
        """Iterate over ciphertext entries in a flat log file."""
        with open(path_to_file, 'rb') as f:
            while True:
                ciphertext = f.read(self.ciphertext_length)

                if not ciphertext:
                    break

                if len(ciphertext) != self.ciphertext_length:
                    raise CriticalError(f'Invalid log database size for {path_to_file}.')

                yield ciphertext

    def _iter_plaintext_entries(self,
                                path_to_file : str,
                                rekey        : BoolRekeyDB = BoolRekeyDB(False)
                                ) -> Iterator[bytes]:
        """Iterate over decrypted plaintext entries in a flat log file."""
        for ciphertext in self._iter_ciphertext_entries(path_to_file):
            plaintext = self.master_key.auth_and_decrypt(ciphertext,
                                                         database = path_to_file,
                                                         rekey    = rekey)
            if plaintext != EMPTY_LOG_ENTRY:
                yield plaintext

    def _store_entries(self,
                       path_to_file   : str,
                       plaintext_list : list[bytes],
                       master_key     : 'MasterKey',
                       rekey          : BoolRekeyDB = BoolRekeyDB(False)
                       ) -> None:
        """Encrypt entries, reserving one authenticated record for an empty log."""
        ciphertext = bytearray()

        for plaintext in plaintext_list or [EMPTY_LOG_ENTRY]:
            ciphertext.extend(master_key.encrypt_and_sign(plaintext, rekey=rekey))

        self._write_file(path_to_file, bytes(ciphertext))

    def insert_log_entry(self, pt_log_entry: bytes) -> None:
        """Encrypt and append a log entry to the database."""
        ciphertext = self.master_key.encrypt_and_sign(pt_log_entry)

        if len(ciphertext) != self.ciphertext_length:
            raise CriticalError('Invalid encrypted log entry length.')

        self._write_file(self.path_to_db, ciphertext, mode='ab')

        delete_at = self.get_delete_at(pt_log_entry)
        if self._next_delete_at is not None and delete_at:
            if self._next_delete_at == 0 or delete_at < self._next_delete_at:
                self._next_delete_at = delete_at

    @staticmethod
    def get_delete_at(log_entry: bytes) -> int:
        """Read the Unix deletion deadline from an authenticated log entry."""
        offset = 2 * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY + FieldLength.TIMESTAMP_SHORT
        return bytes_to_int(log_entry[offset:offset + FieldLength.ENCODED_INTEGER])

    def refresh_deletion_deadline(self) -> None:
        """Load the earliest nonzero deadline after startup or an external rewrite."""
        next_delete_at = 0
        for log_entry in self:
            delete_at = self.get_delete_at(log_entry)
            if delete_at and (next_delete_at == 0 or delete_at < next_delete_at):
                next_delete_at = delete_at

        self._next_delete_at = next_delete_at

    def prune_expired_entries(self) -> None:
        """Atomically remove expired packets, retaining survivor ciphertext and order.

        Call only from the process owning log writes, outside any rekeying or
        external rewrite. Cache the next deadline to avoid scanning on idle polls.
        A partial prune file must never be promoted by startup recovery.
        """
        if self._next_delete_at is None:
            self.refresh_deletion_deadline()

        now = int(time.time())
        if not self._next_delete_at or now < self._next_delete_at:
            return

        next_delete_at = 0
        with open(self.path_to_prune_db, 'wb') as f:
            for ciphertext in self._iter_ciphertext_entries(self.path_to_db):
                log_entry = self.master_key.auth_and_decrypt(ciphertext, database=self.path_to_db)
                delete_at = self.get_delete_at(log_entry)
                if delete_at and delete_at <= now:
                    continue
                f.write(ciphertext)
                if delete_at and (next_delete_at == 0 or delete_at < next_delete_at):
                    next_delete_at = delete_at

            f.flush()
            os.fsync(f.fileno())

        os.replace(self.path_to_prune_db, self.path_to_db)
        self._next_delete_at = next_delete_at

    @staticmethod
    def write_log_entry(assembly_packet : 'AssemblyPacket',
                        profile_pub_key : OnionPublicKeyProfile,
                        contact_pub_key : OnionPublicKeyContact,
                        message_log     : 'MessageLog',
                        origin          : Origin,
                        timestamp       : O[datetime]          = None,
                        timestamp_bytes : O[BytesMsgTimestamp] = None,
                        delete_at       : BytesMsgDeleteAt     = BytesMsgDeleteAt(bytes(FieldLength.ENCODED_INTEGER)),
                        ) -> None:
        """Store a packet with its message timestamp and Unix deletion deadline."""
        if timestamp_bytes is None:
            timestamp_value = int(timestamp.timestamp()) if timestamp is not None else int(time.time())
            timestamp_bytes = BytesMsgTimestamp(struct.pack('<L', timestamp_value))
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise CriticalError('Log entry profile key was invalid.')
        if not isinstance(contact_pub_key, OnionPublicKeyContact):
            raise CriticalError('Log entry contact key was invalid.')
        log_entry = (profile_pub_key.public_bytes_raw + contact_pub_key.public_bytes_raw
                     + timestamp_bytes + delete_at + origin.value + assembly_packet.raw_bytes)

        if len(log_entry) != CompoundFieldLength.LOG_ENTRY:
            raise CriticalError('Invalid log entry length.')

        ensure_dir(DataDir.USER_DATA)
        message_log.insert_log_entry(log_entry)

    def remove_message_logs(self,
                            profile_pub_key : OnionPublicKeyProfile,
                            contact_pub_key : OnionPublicKeyContact,
                            origin          : Origin,
                            message_id      : BytesMessageID,
                            header          : bytes,
                            group_id        : bytes = b'',
                            ) -> None:
        """Remove every fragment and revision of one authenticated author's message."""
        entries = list(self)

        payloads : dict[bytes, MessagePayload] = {}
        pending  : dict[bytes, list[int]]      = {}
        removed  : set[int]                    = set()
        for index, entry in enumerate(entries):
            profile, sender, _, _, direction, packet = separate_headers(
                entry, [CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                        CryptoVarLength.ONION_SERVICE_PUBLIC_KEY, FieldLength.TIMESTAMP_SHORT,
                        FieldLength.ENCODED_INTEGER, FieldLength.ORIGIN_HEADER])
            if profile != profile_pub_key.public_bytes_raw or direction != origin.value:
                continue
            # Outgoing group copies use each member's contact key; incoming
            # requests may only delete records authenticated by their sender.
            if header != MessageHeader.GROUP_MESSAGE or origin == Origin.CONTACT:
                if sender != contact_pub_key.public_bytes_raw:
                    continue
            payload = payloads.setdefault(sender, MessagePayload())
            indices = pending.setdefault(sender, [])
            try:
                payload.add_assembly_packet(MessageAssemblyPacket(packet))
                indices.append(index)
                if not payload.is_complete:
                    continue
                _, stored_id, stored_header, _, content = separate_headers(
                    payload.assemble_message_packet(),
                    [FieldLength.ENCODED_BYTE, FieldLength.MESSAGE_ID,
                     FieldLength.MESSAGE_HEADER, FieldLength.ENCODED_INTEGER])
                if (stored_id == message_id and stored_header == header
                        and (header != MessageHeader.GROUP_MESSAGE
                             or content[:FieldLength.GROUP_ID] == group_id)):
                    removed.update(indices)
            except (CriticalError, SoftError, UnicodeError, ValueError):
                payload.clear_assembly_packets()
                indices.clear()
                continue
            payload.clear_assembly_packets()
            indices.clear()

        if removed:
            retained = [entry for index, entry in enumerate(entries) if index not in removed]
            self._store_entries(self.path_to_temp_db, retained, self.master_key)
            self.replace_database()
            self.refresh_deletion_deadline()

    def move_contact_logs(self,
                          old_profile : OnionPublicKeyProfile,
                          old_address : OnionPublicKeyContact,
                          new_profile : OnionPublicKeyProfile,
                          new_address : OnionPublicKeyContact,
                          ) -> None:
        """Move stored records to a contact's new profile or address.

        Keep group records in their original profile during profile migration.
        Account replacement within a profile also updates its group records.
        Retain record ordering.
        Repeated delivery is harmless because only the old identity is rewritten.
        The caller must pause any other process writing this database.
        """
        old_prefix = old_profile.public_bytes_raw + old_address.public_bytes_raw
        new_prefix = new_profile.public_bytes_raw + new_address.public_bytes_raw
        if old_prefix == new_prefix:
            return

        entries = list(self)

        payloads : dict[Origin, MessagePayload] = {}
        pending  : dict[Origin, list[int]]      = {}

        changed = False
        for index, entry in enumerate(entries):
            # Only inspect the old identity's records, so retries also leave
            # already-moved records and other conversations untouched.
            if not entry.startswith(old_prefix):
                continue

            # Account replacement keeps the profile and its groups unchanged,
            # so both private and group records can use the new address prefix.
            if old_profile == new_profile:
                entries[index] = new_prefix + entry[len(old_prefix):]
                changed = True
                continue

            # Profile migration must distinguish private messages from groups.
            # Reassemble each direction separately and remember every fragment's
            # record index so a complete message can be moved together.
            _, origin_bytes, assembly_packet = separate_headers(
                entry, [len(old_prefix) + FieldLength.TIMESTAMP_SHORT + FieldLength.ENCODED_INTEGER,
                        FieldLength.ORIGIN_HEADER])
            origin  = Origin.USER if origin_bytes == Origin.USER else Origin.CONTACT
            payload = payloads.setdefault(origin, MessagePayload())
            indices = pending.setdefault(origin, [])
            try:
                payload.add_assembly_packet(MessageAssemblyPacket(assembly_packet))
                indices.append(index)
                if not payload.is_complete:
                    continue

                # Move only private messages; group records belong to their original profile.
                _, _, header, _, _ = separate_headers(
                    payload.assemble_message_packet(),
                    [FieldLength.ENCODED_BYTE, FieldLength.MESSAGE_ID,
                     FieldLength.MESSAGE_HEADER, FieldLength.ENCODED_INTEGER])
                if header == MessageHeader.PRIVATE_MESSAGE:
                    for entry_index in indices:
                        entries[entry_index] = new_prefix + entries[entry_index][len(old_prefix):]
                    changed = True
            except (CriticalError, SoftError, UnicodeError, ValueError):
                # Leave canceled, noise, or malformed records untouched and
                # discard their assembly state before reading the next message.
                payload.clear_assembly_packets()
                indices.clear()
                continue

            # The complete message has been classified; start a fresh assembly
            # for the next message from this direction.
            payload.clear_assembly_packets()
            indices.clear()

        if changed:
            self._store_entries(self.path_to_temp_db, entries, self.master_key)
            self.replace_database()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Database Status                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def verify_file(self,
                    path_to_file : str,
                    rekey        : BoolRekeyDB = BoolRekeyDB(False)
                    ) -> bool:
        """Require at least one record and authenticate every record in a log file."""
        if not os.path.isfile(path_to_file):
            return False

        authenticated_record = False
        try:
            for ciphertext in self._iter_ciphertext_entries(path_to_file):
                self.master_key.auth_and_decrypt(ciphertext, rekey=rekey)
                authenticated_record = True
        except (CriticalError, nacl.exceptions.CryptoError, OSError, ValidationError):
            return False

        return authenticated_record

    def check_for_temp_database(self) -> None:
        """Replace current database with a valid temp database if one exists."""
        if os.path.isfile(self.path_to_temp_db):
            if self.verify_file(self.path_to_temp_db):
                self.replace_database()
            else:
                os.remove(self.path_to_temp_db)

    @staticmethod
    def check_log_file_exists(file_name: str) -> None:
        """Check that the log file exists."""
        ensure_dir(DataDir.USER_DATA)
        if not os.path.isfile(file_name):
            raise SoftError('No log database available.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Getters                                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    def export_logs(self,
                    contact_list : 'ContactList',
                    selection    : MessageLogSelection,
                    msg_to_load  : IntMsgToLoad  = IntMsgToLoad(0),
                    export       : BoolExportLog = BoolExportLog(False),
                    *,
                    since        : O[int]        = None,
                    ) -> O[str]:
        """Load messages from the log database and display or export them."""
        message_log, conversation_start = self.collect_logs(contact_list, selection, msg_to_load, since=since)

        if not message_log:
            raise SoftError(f"No logged messages for {selection.window_type} '{selection.window_name}'.", clear_before=True)

        text_width = 120
        m_dir      = 'sent to' if self.settings.program_id == ProgramID.TX else 'to/from'

        # Escape '%' first so literal escape sequences and path separators stay distinct.
        export_name = selection.window_name.value.replace('%', '%25').replace('/', '%2F').replace('\\', '%5C')

        export_file_dir  = os.path.abspath(DataDir.EXPORTED_LOGS)
        fname_timestamp  = datetime.now().strftime('%y_%m_%d__%H_%M_%S_%f')[:-4]
        export_file_name = f'{self.settings.program_name} - Plaintext log ({export_name}) [{fname_timestamp}]'
        path_to_file     = os.path.join(export_file_dir, export_file_name)

        if export:
            if os.path.dirname(os.path.realpath(path_to_file)) != export_file_dir:
                raise SoftError('Unsafe log export destination.', clear_before=True)
            ensure_dir(export_file_dir)

        subset = f'{msg_to_load} most recent ' if msg_to_load != 0 else ''
        title  = textwrap.fill(f'Log file of {subset}message(s) {m_dir} {selection.window_type} {selection.window_name}',
                               text_width)

        with (open(path_to_file, 'x', encoding='utf-8', opener=private_file_opener) if export
              else nullcontext(sys.stdout)) as log_file:
            first_displayed_message = min(message_log)

            log_file.write(f'{title}\n')
            log_file.write(text_width * '═' + '\n')
            log_file.write(f'Conversation started on {(conversation_start or first_displayed_message):%Y-%m-%d}\n')
            MessageLog.write_log_messages(message_log, contact_list, log_file, text_width)
            log_file.write('<End of log file>\n\n')

        if export:
            MessageLog.open_export_directory(export_file_dir)
            return path_to_file
        return None

    def collect_logs(self,
                     contact_list : 'ContactList',
                     selection    : MessageLogSelection,
                     msg_to_load  : IntMsgToLoad = IntMsgToLoad(0),
                     *,
                     since        : O[int]       = None,
                     ) -> tuple[MessageLogDict, O[datetime]]:
        """Replay rows on or after the given Unix second, apply edits and limit the result."""
        message_payloads : MessageLogPayloadDict = {}
        message_log      : MessageLogDict        = {}

        group_msg_id     = b''
        selected_profile = selection.profile_pub_key
        selected_contact = selection.contact_pub_key
        selected_group   = selection.group_id

        MessageLog.check_log_file_exists(self.path_to_db)

        header_list = [CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                       CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                       FieldLength.TIMESTAMP_SHORT,
                       FieldLength.ENCODED_INTEGER,
                       FieldLength.ORIGIN_HEADER]

        for log_entry in self:

            profile_bytes, contact_bytes, timestamp_bytes, effective_delete_at, origin_header_bytes, assembly_packet \
                = separate_headers(log_entry, header_list)

            # Every packet of a stored message has the same little-endian log timestamp.
            if since is not None and int.from_bytes(timestamp_bytes, 'little') < since:
                continue

            timestamp       = bytes_to_timestamp(timestamp_bytes)
            profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
            contact_pub_key = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(contact_bytes))
            window_uid      = WindowUID.for_profile_contact(profile_pub_key, contact_pub_key)

            try:
                contact = contact_list.get_contact_by_pub_key(contact_pub_key, profile_pub_key)
            except KeyError:
                continue
            origin = Origin.USER if origin_header_bytes == Origin.USER else Origin.CONTACT

            if selected_contact is not None and (profile_pub_key != selected_profile
                                                 or contact_pub_key != selected_contact):
                continue
            if selected_group is not None and profile_pub_key != selected_profile:
                continue

            message_payload = MessageLog.get_message_payload(message_payloads, window_uid, origin)

            try:
                message_payload.add_assembly_packet(MessageAssemblyPacket(assembly_packet))
            except (CriticalError, SoftError):
                continue

            if not message_payload.is_complete:
                continue

            try:
                group_msg_id = MessageLog.add_complete_message_to_message_list(selection,
                                                                               contact,
                                                                               timestamp,
                                                                               group_msg_id,
                                                                               message_log,
                                                                               message_payload,
                                                                               origin,
                                                                               stored_delete_at=bytes_to_int(effective_delete_at))
            except (SoftError, UnicodeError, ValueError):
                continue
            finally:
                message_payload.clear_assembly_packets()

        conversation_start = min(message_log) if message_log else None

        return MessageLog.limit_message_log(message_log, msg_to_load), conversation_start

    @staticmethod
    def limit_message_log(message_log: MessageLogDict,
                          msg_to_load: IntMsgToLoad
                          ) -> MessageLogDict:
        """Return the full message log or only the last requested messages."""
        if msg_to_load == 0 or len(message_log) <= msg_to_load:
            return message_log
        return dict(list(message_log.items())[-msg_to_load:])

    @staticmethod
    def add_complete_message_to_message_list(selection        : MessageLogSelection,
                                             contact          : 'Contact',
                                             timestamp        : datetime,
                                             group_msg_id     : bytes,
                                             message_log      : MessageLogDict,
                                             payload          : MessagePayload,
                                             origin           : Origin,
                                             *,
                                             stored_delete_at : int,
                                             ) -> bytes:
        """Add complete log file message to `message_log`."""
        flags_byte, message_id_bytes, header, delete_at_bytes, message = separate_headers(
            payload.assemble_message_packet(),
            [FieldLength.ENCODED_BYTE, FieldLength.MESSAGE_ID,
             FieldLength.MESSAGE_HEADER, FieldLength.ENCODED_INTEGER])

        if (len(flags_byte) != FieldLength.ENCODED_BYTE
                or flags_byte[0] & ~int(MessageFlags.EDIT_MESSAGE | MessageFlags.WHISPER)):
            raise SoftError('Error: Logged message had unsupported flags.', output=False)
        if len(message_id_bytes) != FieldLength.MESSAGE_ID:
            raise SoftError('Error: Logged message had an invalid message ID.', output=False)
        message_id = BytesMessageID(message_id_bytes)

        if len(delete_at_bytes) != FieldLength.ENCODED_INTEGER:
            raise SoftError('Error: Logged message had an invalid deletion deadline.', output=False)
        whisper = BoolIsWhisperedMessage(bool(flags_byte[0] & MessageFlags.WHISPER))

        # Stored metadata records the recipient's expiry decision at receipt.
        delete_at = stored_delete_at
        if delete_at and delete_at <= int(time.time()):
            return group_msg_id

        if header == MessageHeader.GROUP_MESSAGE and selection.window_type == WindowType.GROUP:
            purp_group_id, message = separate_header(message, FieldLength.GROUP_ID)
            if selection.group_id is None or purp_group_id != selection.group_id.raw_bytes:
                return group_msg_id

            purp_msg_id, message = separate_header(message, FieldLength.GROUP_MSG_ID)
            if origin == Origin.USER:
                if purp_msg_id == group_msg_id:
                    return group_msg_id
                group_msg_id = purp_msg_id

        elif header != MessageHeader.PRIVATE_MESSAGE or selection.window_type != WindowType.CONTACT:
            return group_msg_id

        content = message.decode()
        if flags_byte[0] & MessageFlags.EDIT_MESSAGE:
            for original in message_log.values():
                if not isinstance(original, Message):
                    continue
                edited = original.apply_edit(contact, origin, message_id, content, whisper, delete_at,
                                              timestamp=timestamp)
                if edited:
                    break
            return group_msg_id

        # Stored timestamps have second precision; keep every message under a unique key.
        entry_timestamp = timestamp
        while entry_timestamp in message_log:
            entry_timestamp += timedelta(microseconds=1)
        message_log[entry_timestamp] = Message(timestamp    = timestamp,
                                               contact      = contact,
                                               msg_origin   = origin,
                                               msg_content  = content,
                                               is_whispered = whisper,
                                               is_event_msg = False,
                                               delete_at    = delete_at,
                                               message_id   = message_id)

        return group_msg_id

    @staticmethod
    def write_log_messages(message_log  : MessageLogDict,
                           contact_list : 'ContactList',
                           file         : IO[str],
                           width        : int,
                           ) -> None:
        """Write plaintext log rows with aligned authors and date separators."""
        handles = {}
        for message in message_log.values():
            if isinstance(message, SystemMessage):
                continue
            pub_key = message.contact.onion_pub_key
            if contact_list.has_pub_key(pub_key):
                handles[pub_key] = contact_list.get_nick_by_pub_key(pub_key).value
            else:
                handles[pub_key] = message.contact.nick.value

        longest_handle = max([len(SpecialHandle.USER), *(len(handle) for handle in handles.values())])
        previous_date  = min(message_log).date()

        for message in message_log.values():
            if isinstance(message, SystemMessage):
                handle = SpecialHandle.SYSTEM_MESSAGE + ' '
            elif message.is_event_msg:
                handle = SpecialHandle.EVENT + ' '
            else:
                author = SpecialHandle.USER if message.is_from_user else message.contact.nick.value
                handle = author.rjust(longest_handle)
                if message.is_whispered:
                    handle += ' (whisper)'
                handle += ': '
            handle = f'{message.timestamp:%H:%M:%S.%f}'[:-4] + ' ' + handle

            wrapper = textwrap.TextWrapper(width=width, initial_indent=handle, subsequent_indent=len(handle) * ' ')
            wrapped = wrapper.fill(message.msg_content) or handle
            if previous_date != message.timestamp.date():
                file.write(f'00:00 -!- Date changed to {message.timestamp.date()}\n')
            file.write(f'{wrapped}\n')
            previous_date = message.timestamp.date()

    @staticmethod
    def open_export_directory(directory: str) -> None:
        """Open the exported-log directory with xdg-open when available."""
        xdg_open = shutil.which('xdg-open')
        if xdg_open is None:
            return

        try:
            subprocess.Popen([xdg_open, os.path.abspath(directory)],
                             stdin             = subprocess.DEVNULL,
                             stdout            = subprocess.DEVNULL,
                             stderr            = subprocess.DEVNULL,
                             start_new_session = True)
        except OSError:
            return

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Deleters                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def remove_logs(self,
                    contact_list : 'ContactList',
                    group_list   : 'GroupList',
                    selector     : bytes
                    ) -> None:
        """Remove log entries for selector (public key of an address/group ID)."""
        ensure_dir(DataDir.USER_DATA)

        message_payloads    : MessageLogPayloadDict      = {}
        payload_log_entries : MessageLogPayloadEntryDict = {}

        entries_to_keep = []  # type: list[bytes]
        removed         = False

        selector, contact = self.parse_log_selector(selector)

        MessageLog.check_log_file_exists(self.path_to_db)

        header_list = [CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                       CryptoVarLength.ONION_SERVICE_PUBLIC_KEY,
                       FieldLength.TIMESTAMP_SHORT,
                       FieldLength.ENCODED_INTEGER,
                       FieldLength.ORIGIN_HEADER]

        contact_profile: O[OnionPublicKeyProfile] = None
        contact_key    : O[OnionPublicKeyContact] = None
        group_profile  : O[OnionPublicKeyProfile] = None
        selected_group : O[GroupID]               = None

        if contact and len(selector) == 2 * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY:
            profile_bytes, contact_bytes = separate_header(selector, CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
            contact_profile              = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
            contact_key                  = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(contact_bytes))

        elif not contact and len(selector) == (CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
                                               + FieldLength.GROUP_ID):
            profile_bytes, group_bytes = separate_header(selector, CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
            group_profile              = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
            selected_group             = GroupID(group_bytes)

        for log_entry in self:

            profile_bytes, contact_bytes, _timestamp, _delete_at, origin_header_bytes, assembly_packet = separate_headers(log_entry, header_list)

            origin          = Origin.USER if origin_header_bytes == Origin.USER else Origin.CONTACT
            profile_pub_key = OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
            contact_pub_key = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(contact_bytes))
            window_uid      = WindowUID.for_profile_contact(profile_pub_key, contact_pub_key)

            if contact:
                matches = ((profile_pub_key == contact_profile and contact_pub_key == contact_key)
                           if contact_key is not None
                           else contact_pub_key.public_bytes_raw == selector)
                if matches:
                    removed = True
                else:
                    entries_to_keep.append(log_entry)

            else:
                if group_profile is not None and profile_pub_key != group_profile:
                    entries_to_keep.append(log_entry)
                    continue
                message_payload = MessageLog.get_message_payload    (message_payloads,    window_uid, origin)
                log_entryies    = MessageLog.get_payload_log_entries(payload_log_entries, window_uid, origin)

                try:
                    message_payload.add_assembly_packet(MessageAssemblyPacket(assembly_packet))
                except (CriticalError, SoftError):
                    log_entryies.clear()
                    continue

                log_entryies.append(log_entry)

                if not message_payload.is_complete:
                    continue

                try:
                    removed = MessageLog.check_message_payload_fate(entries_to_keep = entries_to_keep,
                                                                    payload         = message_payload,
                                                                    payload_entries = log_entryies,
                                                                    removed         = removed,
                                                                    selector        = (selected_group.raw_bytes
                                                                                       if selected_group is not None
                                                                                       else selector))
                except (SoftError, UnicodeError, ValueError):
                    continue
                finally:
                    message_payload.clear_assembly_packets()
                    log_entryies.clear()

        self._store_entries(self.path_to_temp_db, entries_to_keep, self.master_key)
        self.replace_database()

        try:
            if contact:
                if contact_key is not None and contact_profile is not None:
                    handle = contact_list.get_contact_by_pub_key(contact_key, contact_profile).nick.value
                else:
                    onion_pub_key = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(selector))
                    handle        = contact_list.get_nick_by_pub_key(onion_pub_key).value
            else:
                handle = (group_list.get_group_by_id(selected_group, group_profile).group_name.value
                          if selected_group is not None and group_profile is not None
                          else group_list.get_group_by_id(GroupID(selector)).group_name.value)
        except KeyError:
            if contact:
                onion_pub_key = (contact_key if contact_key is not None
                                 else OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(selector)))
                handle = onion_pub_key.short_address
            else:
                handle = b58encode(selector)

        action   = 'Removed' if removed else 'Found no'
        win_type = 'contact' if contact else 'group'

        raise SoftError(f"{action} log entries for {win_type} '{handle}'.")

    @staticmethod
    def parse_log_selector(selector: bytes) -> tuple[bytes, bool]:
        """Parse a log selector into raw bytes and indicate whether it selects a contact."""
        if len(selector) == 2 * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY:
            profile_bytes, contact_bytes = separate_header(selector, CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
            OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
            OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(contact_bytes))
            return selector, True

        if len(selector) == CryptoVarLength.ONION_SERVICE_PUBLIC_KEY + FieldLength.GROUP_ID:
            profile_bytes, group_bytes = separate_header(selector, CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
            OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(profile_bytes))
            GroupID(group_bytes)
            return selector, False

        if len(selector) == CryptoVarLength.ONION_SERVICE_PUBLIC_KEY:
            return selector, True

        if len(selector) == FieldLength.ONION_ADDRESS:
            try:
                onion_pub_key = OnionPublicKeyContact.from_onion_address_bytes(selector)
            except (UnicodeError, ValidationError) as exc:
                raise SoftError('Error: Invalid address selector.', output=False) from exc
            return onion_pub_key.public_bytes_raw, True

        if len(selector) == FieldLength.GROUP_ID:
            return selector, False

        raise SoftError('Error: Invalid log selector.', output=False)

    @staticmethod
    def check_message_payload_fate(*,
                                   entries_to_keep : list[bytes],
                                   payload         : MessagePayload,
                                   payload_entries : list[bytes],
                                   removed         : bool,
                                   selector        : bytes
                                   ) -> bool:
        """Check whether the packet should be kept."""
        _, _, header, _delete_at, message = separate_headers(
            payload.assemble_message_packet(),
            [FieldLength.ENCODED_BYTE, FieldLength.MESSAGE_ID,
             FieldLength.MESSAGE_HEADER, FieldLength.ENCODED_INTEGER])

        if header == MessageHeader.PRIVATE_MESSAGE:
            entries_to_keep.extend(payload_entries)

        elif header == MessageHeader.GROUP_MESSAGE:
            group_id, _ = separate_header(message, FieldLength.GROUP_ID)
            if group_id == selector:
                removed = True
            else:
                entries_to_keep.extend(payload_entries)

        return removed

    @staticmethod
    def get_message_payload(message_payloads : MessageLogPayloadDict,
                            window_uid       : WindowUID,
                            origin           : Origin,
                            ) -> MessagePayload:
        """Get the local message payload accumulator for a contact and direction."""
        return message_payloads.setdefault((window_uid, origin), MessagePayload())

    @staticmethod
    def get_payload_log_entries(payload_log_entries : MessageLogPayloadEntryDict,
                                window_uid          : WindowUID,
                                origin              : Origin,
                                ) -> list[bytes]:
        """Get the local log entry list for a contact and direction."""
        return payload_log_entries.setdefault((window_uid, origin), [])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Rekeying                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Re-encrypt the log database to a temporary database file."""
        rekey_path = self.path_to_rekey_db
        if migration_id is not None:
            rekey_path += f'_{migration_id}'

        plaintext_entries = list(self)
        self._store_entries(rekey_path, plaintext_entries, new_master_key, rekey=BoolRekeyDB(True))

        if not self.verify_file(rekey_path, rekey=BoolRekeyDB(True)):
            raise CriticalError(f"Writing to database '{rekey_path}' failed verification.")

    def migrate_to_rekeyed_db(self) -> None:
        """Replace the active log database with the rekeyed copy."""
        os.replace(self.path_to_rekey_db, self.path_to_db)

    def replace_database(self) -> None:
        """Replace the active log database with the temp file."""
        if os.path.isfile(self.path_to_temp_db):
            os.replace(self.path_to_temp_db, self.path_to_db)
