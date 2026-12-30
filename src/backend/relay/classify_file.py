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
import stat

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import ValidationError
from src.common.statics import RelayLimits
from src.common.utils.validators import validate_bytes
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileFragment, validate_classified_file_name


@dataclass(frozen=True, slots=True)
class ClassifyFileUpload:
    """Hold the selected file snapshot used for both commitment and fragments."""

    token     : bytes = field(repr=False)
    file_name : str
    file_data : bytes = field(repr=False)

    def to_fragments(self) -> Iterator[DatagramClassifyCommit | DatagramClassifyFileFragment]:
        """Yield the commitment, then multicast-sized fragments with a final checksum."""
        timestamp = datetime.now()
        yield DatagramClassifyCommit(self.token, blake2b(self.file_data), timestamp)

        payload  = self.file_name.encode() + b'\x00' + self.file_data
        checksum = blake2b(payload)
        size     = RelayLimits.FILE_FRAGMENT_SIZE
        total    = (len(payload) + size - 1) // size
        for index in range(total):
            yield DatagramClassifyFileFragment(self.token,
                                               index + 1,
                                               total,
                                               payload[index * size:(index + 1) * size],
                                               checksum if index + 1 == total else None,
                                               timestamp)


def read_classified_file(token: bytes, path: Path) -> ClassifyFileUpload:
    """Snapshot one regular file within the normal Relay file-size budget."""
    validate_bytes(token, label='classify file token', is_length=32)
    validate_classified_file_name(path.name)

    file_descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(file_descriptor, 'rb') as selected_file:
        selected_stat = os.fstat(selected_file.fileno())
        if not stat.S_ISREG(selected_stat.st_mode):
            raise ValidationError('Select a regular file to classify.')
        if selected_stat.st_size > RelayLimits.MAX_FILE_SIZE:
            raise ValidationError('Classified file exceeded the file-size limit.')
        data = selected_file.read(RelayLimits.MAX_FILE_SIZE + 1)

    if len(data) > RelayLimits.MAX_FILE_SIZE:
        raise ValidationError('Classified file exceeded the file-size limit.')

    return ClassifyFileUpload(token, path.name, data)
