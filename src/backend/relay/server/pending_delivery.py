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

from base64 import b85encode
from collections.abc import Iterator
from contextlib import contextmanager
from hmac import compare_digest
from typing import Optional as O, TYPE_CHECKING

from src.backend.relay.delivery_receipt import (
    DELIVERY_CHECKSUM_SIZE,
    DELIVERY_NONCE_SIZE,
    DELIVERY_TRAILER_SIZE,
    FIRST_DELETE_TOKEN,
)
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.statics import BufferFileName, DomainSeparator, ProgramID, RelayLimits
from src.database.database import TFCBufferKeyDatabase

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_symmetric import BufferKey


@contextmanager
def lock_contact_buffer(directory: str) -> Iterator[None]:
    """Serialize batch creation and confirmation only within one contact buffer."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


class PendingDelivery:
    """Retain one exact wire response and the ciphertext records it may delete."""

    def __init__(self,
                 packet         : bytes,
                 buffered_files : dict[str, bytes],
                 *,
                 add_checksum   : bool = True,
                 ) -> None:
        """Checksum a new batch or preserve the binary response recovered from storage."""
        self.stored_response : bytes            = self._add_delivery_checksum(packet) if add_checksum else packet
        self.buffered_files  : dict[str, bytes] = buffered_files

    @property
    def response(self) -> bytes:
        """Encode the stored delivery trailer for HTTP."""
        packet  = memoryview(self.stored_response)[:-DELIVERY_TRAILER_SIZE]
        trailer = self.stored_response[-DELIVERY_TRAILER_SIZE:]
        return b''.join((packet, b85encode(trailer)))

    @staticmethod
    def _add_delivery_checksum(packet: bytes) -> bytes:
        """Append a fresh batch nonce and an unkeyed checksum in the final 32 bytes.

        Retain the resulting response unchanged until acknowledged. The nonce
        distinguishes separate deliveries containing identical packet bytes.
        """
        data = packet + os.urandom(DELIVERY_NONCE_SIZE)
        return data + blake2b(data, person=DomainSeparator.RELAY_DELIVERY_CHECKSUM, digest_size=DELIVERY_CHECKSUM_SIZE)


class PendingDeliveryDatabase(TFCBufferKeyDatabase):
    """Keep one encrypted outstanding batch inside its contact's buffer directory.

    A directory lock serializes requests that share this contact buffer.
    Ciphertext digests prevent a delayed acknowledgement from deleting a newer
    record if an outgoing buffer filename has been reused.
    """

    def __init__(self,
                 buffer_key : 'BufferKey',
                 directory  : str,
                 channel    : str,
                 ) -> None:
        """Select the contact directory and delivery channel before opening storage."""
        self._directory = directory
        super().__init__(f'pending_{channel}', buffer_key, ProgramID.RP)

    @property
    def database_dir(self) -> str:
        """Keep pending data subject to the existing contact-buffer cleanup."""
        return self._directory

    def load_pending(self) -> O[PendingDelivery]:
        """Recover a complete encrypted batch, including an interrupted atomic write."""
        try:
            # Allow Base85 expansion plus the bounded file map and AEAD overhead.
            stored = self.load_database(max_bytes=RelayLimits.MAX_FILE_SIZE * 5 // 4 + 64 * 1024)
        except FileNotFoundError:
            return None

        header, separator, response = stored.partition(b'\n')
        if not separator or len(response) < DELIVERY_TRAILER_SIZE:
            raise ValueError('Invalid pending delivery.')

        buffered_files = self._decode_buffered_files(header)
        return PendingDelivery(response, buffered_files, add_checksum=False)

    @classmethod
    def _decode_buffered_files(cls, header: bytes) -> dict[str, bytes]:
        """Decode the bounded file map from the stored delivery header."""
        encoded_files = json.loads(header)
        if not isinstance(encoded_files, dict) or len(encoded_files) > 50:
            raise ValueError('Invalid pending delivery file map.')

        buffered_files: dict[str, bytes] = {}
        for name, encoded_digest in encoded_files.items():
            file_name, digest = cls._decode_buffered_file(name, encoded_digest)
            buffered_files[file_name] = digest
        return buffered_files

    @staticmethod
    def _decode_buffered_file(name: object, encoded_digest: object) -> tuple[str, bytes]:
        """Validate a buffered filename and decode its lowercase hexadecimal digest."""
        if not isinstance(name, str) or not isinstance(encoded_digest, str):
            raise ValueError('Invalid pending delivery file entry.')

        prefix, dot, number = name.rpartition('.')
        if (not dot or prefix not in (BufferFileName.RELAY_BUF_OUTGOING_MESSAGE,
                                      BufferFileName.RELAY_BUF_OUTGOING_FILE)
                or not number.isascii() or not number.isdecimal()):
            raise ValueError('Invalid pending delivery filename.')

        digest = bytes.fromhex(encoded_digest)
        if len(digest) != DELIVERY_CHECKSUM_SIZE or digest.hex() != encoded_digest:
            raise ValueError('Invalid pending delivery ciphertext digest.')
        return name, digest

    def store_pending(self, pending: PendingDelivery) -> None:
        """Atomically persist the response before any of its bytes are served."""
        files  = {name: digest.hex() for name, digest in pending.buffered_files.items()}
        header = json.dumps(files, separators=(',', ':')).encode('ascii')
        self.store_database(header + b'\n' + pending.stored_response)

    def confirm_pending(self, delete_token: bytes) -> O[PendingDelivery]:
        """Delete exactly an acknowledged batch, or retain it for an identical retry."""
        pending = self.load_pending()

        if (         pending is None
              or     delete_token == FIRST_DELETE_TOKEN
              or not compare_digest(delete_token, pending.stored_response[-DELIVERY_CHECKSUM_SIZE:])):
            return pending

        for name, expected_digest in pending.buffered_files.items():
            path = os.path.join(self.database_dir, name)

            try:
                with open(path, 'rb') as file:
                    ciphertext = file.read()
                if compare_digest(blake2b(ciphertext), expected_digest):
                    os.remove(path)
            except FileNotFoundError:
                continue

        os.remove(self.path_to_db)
        self._sync_directory()
        return None
