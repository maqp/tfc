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

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from src.backend.relay.classify_file import ClassifyFileUpload, read_classified_file
from src.common.crypto.algorithms.blake2b import blake2b
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileFragment


@dataclass(frozen=True, slots=True)
class ClassifiedFileProbe(ClassifyFileUpload):
    """Send altered file packets through Relay's real outgoing diode process."""

    packets: tuple[DatagramClassifyCommit | DatagramClassifyFileFragment, ...]

    def to_fragments(self) -> Iterator[DatagramClassifyCommit | DatagramClassifyFileFragment]:
        """Yield the probe packets without changing Receiver's parser or importer."""
        return iter(self.packets)


def read_classification_probe(token  : bytes,
                              path   : Path,
                              method : str,
                              ) -> ClassifiedFileProbe:
    """Read the selected file normally, then alter its outgoing packet stream."""
    upload  = read_classified_file(token, path)
    packets = list(upload.to_fragments())
    first   = packets[1]
    if not isinstance(first, DatagramClassifyFileFragment) or first.packet_total < 3:
        raise AssertionError('Classification probes require a file spanning at least three fragments')

    changed = bytes([first.payload_fragment[0] ^ 1]) + first.payload_fragment[1:]
    corrupt = DatagramClassifyFileFragment(token, first.packet_number, first.packet_total,
                                           changed, first.payload_checksum, first.ts)
    if method == 'corrupt':
        packets[1] = corrupt
    elif method == 'conflicting':
        # Retain the bad first slice, then reject the contradictory copy and final checksum.
        packets.insert(1, corrupt)
    elif method == 'missing':
        del packets[2]
    elif method == 'hash-mismatch':
        packets[0] = DatagramClassifyCommit(token, blake2b(b'Another file was approved'), first.ts)
    else:
        raise AssertionError(f'Unknown classification probe: {method}')
    return ClassifiedFileProbe(upload.token, upload.file_name, upload.file_data, tuple(packets))
