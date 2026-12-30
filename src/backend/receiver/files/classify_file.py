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

from pathlib import Path
from typing import Optional as O

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import RelayLimits
from src.common.utils.io import store_unique
from src.common.utils.validators import validate_bytes
from src.datagrams.rp_rx.classify_file import (
    DatagramClassifyCommit,
    DatagramClassifyFileCancel,
    DatagramClassifyFileFragment,
    validate_classified_file_name,
)


class ClassifyFileImport:
    """Keep one prompt authorization and its pinned, bounded partial import."""

    def __init__(self) -> None:
        """Start without permission to import a file."""
        self.token        : O[bytes] = None
        self.file_hash    : O[bytes] = None
        self.packet_total : int      = 0

        self.fragments: dict[int, DatagramClassifyFileFragment] = {}

    def authorize(self, token: bytes) -> None:
        """Replace the previous prompt and discard its partial file."""
        try:
            validate_bytes(token, label='classify file token', is_length=32)
        except ValidationError as error:
            raise SoftError('Invalid classify file token.') from error
        self.clear()
        self.token = token

    def clear(self) -> None:
        """Consume the token and discard all import state."""
        self.token        = None
        self.file_hash    = None
        self.packet_total = 0
        self.fragments.clear()

    def receive(self, datagram: DatagramClassifyCommit | DatagramClassifyFileCancel | DatagramClassifyFileFragment) -> O[Path]:
        """Accept only the current prompt, pin its hash, and store verified bytes."""
        if self.token is None or datagram.classify_file_token != self.token:
            return None
        if isinstance(datagram, DatagramClassifyFileCancel):
            self.clear()
            return None
        if isinstance(datagram, DatagramClassifyCommit):
            if self.file_hash is None:
                self.file_hash = datagram.file_hash
            elif self.file_hash != datagram.file_hash:
                raise ValidationError('Classified file hash was already pinned.')
            return None
        if self.file_hash is None:
            return None
        if self.packet_total and datagram.packet_total != self.packet_total:
            raise ValidationError('Classified file fragment count changed.')
        previous = self.fragments.get(datagram.packet_number)
        if previous is not None:
            if (previous.payload_fragment != datagram.payload_fragment
                    or previous.payload_checksum != datagram.payload_checksum):
                raise ValidationError('Conflicting classified file fragment.')
            return None

        self.packet_total = datagram.packet_total
        self.fragments[datagram.packet_number] = datagram
        if len(self.fragments) != self.packet_total:
            return None

        try:
            return self.store_completed_file()
        finally:
            # Consume authorization even on validation or storage failure.
            self.clear()

    def store_completed_file(self) -> Path:
        """Validate reassembly, basename, and pinned hash before touching disk."""
        payload  = b''.join(self.fragments[number].payload_fragment for number in range(1, self.packet_total + 1))
        checksum = self.fragments[self.packet_total].payload_checksum

        if len(payload) > RelayLimits.MAX_FILE_SIZE + 256 or blake2b(payload) != checksum:
            raise ValidationError('Classified file reassembly checksum failed.')

        name_bytes, separator, file_data = payload.partition(b'\x00')

        if not separator or len(file_data) > RelayLimits.MAX_FILE_SIZE:
            raise ValidationError('Classified file payload was invalid.')

        try:
            file_name = name_bytes.decode()
        except UnicodeDecodeError as error:
            raise ValidationError('Classified file name was not valid UTF-8.') from error

        validate_classified_file_name(file_name)
        if blake2b(file_data) != self.file_hash:
            raise ValidationError('Classified file did not match its pinned hash.')

        directory   = Path.home() / 'Downloads' / 'tfc' / 'classified'
        stored_name = store_unique(str(directory), file_name, file_data)
        return directory / stored_name
