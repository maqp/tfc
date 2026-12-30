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

import base64
import fcntl
import os
import sys
import tempfile

from enum import Enum, IntEnum


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                   Enums                                   │
# └───────────────────────────────────────────────────────────────────────────┘

class QubesLimits(IntEnum):
    """Bound qrexec records and their on-disk backlog.

    Note: This is a standalone copy of the statics.py file Enums.
    Edit both at the same time.
    """
    RECEIVER_RECORD_BYTES = 256 * 1024 ** 2  # Base85-encoded 200 MiB Passthrough files plus framing.
    RELAY_RECORD_BYTES    = 256 * 1024 ** 2  # Base85-encoded 200 MiB Source files plus framing.
    BUFFER_FILE_COUNT     = 1000
    BUFFER_TOTAL_BYTES    = 1024 ** 3


class QubesDir(Enum):
    """Qubes directory enum."""
    BUFFER_FILE_DIR  = '/home/user/.tfc/buffered_incoming_packets'


class QubesFile(Enum):
    """Qubes file enum."""
    BUFFER_FILE_NAME = 'buffered_incoming_packet'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Storage Utils                               │
# └───────────────────────────────────────────────────────────────────────────┘

def ensure_dir(directory: str) -> None:
    """Ensure directory exists."""
    name = os.path.dirname(directory)
    if not os.path.exists(name):
        try:
            os.makedirs(name)
        except FileExistsError:
            pass


def next_buffer_filename(file_dir  : str,
                         file_name : str,
                         file_size : int,
                         ) -> str | None:
    """Choose the next numbered filename, or reject a packet exceeding quotas.

    The caller must hold the writer lock until the new file is published.
    """
    prefix = f'{file_name}.'
    count  = 0
    total  = file_size
    ctr    = 0

    with os.scandir(file_dir) as entries:
        for entry in entries:
            suffix    = entry.name.removeprefix(prefix)
            is_packet = entry.name.startswith(prefix) and suffix.isdigit()

            # Count temporary files left by interrupted writes against the quota too.
            if not is_packet and not entry.name.startswith('.incoming-'):
                continue

            try:
                # Add the stored file's length in bytes to the total, which
                # already includes the new packet, to enforce the backlog quota.
                total += entry.stat().st_size
            except FileNotFoundError:
                continue  # Receiver consumed this packet during the scan.

            count += 1
            if is_packet:
                ctr = max(ctr, int(suffix) + 1)
            if count >= QubesLimits.BUFFER_FILE_COUNT or total > QubesLimits.BUFFER_TOTAL_BYTES:
                return None

    if total > QubesLimits.BUFFER_TOTAL_BYTES:
        return None

    return f'{file_name}.{ctr}'


def write_buffer_file(file_dir  : str,
                      file_name : str,
                      file_data : bytes,
                      ) -> None:
    """Sync and publish a complete buffer file, cleaning up failed writes.

    The caller must hold the writer lock to preserve quota and filename checks.
    """
    with tempfile.NamedTemporaryFile(dir=file_dir, prefix='.incoming-', delete=False) as packet_file:
        temporary_path = packet_file.name
        try:
            packet_file.write(file_data)
            packet_file.flush()
            os.fsync(packet_file.fileno())
            os.rename(temporary_path, f'{file_dir}/{file_name}')
        finally:
            if os.path.exists(temporary_path):
                os.remove(temporary_path)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                     IO                                    │
# └───────────────────────────────────────────────────────────────────────────┘

def read_qrexec_record() -> bytes | None:
    """Read one bounded input record, rejecting oversized records before encoding."""
    limit = QubesLimits.RELAY_RECORD_BYTES if sys.argv[1:] == ['--source'] else QubesLimits.RECEIVER_RECORD_BYTES
    data  = sys.stdin.buffer.readline(limit + 1)
    if len(data) > limit:
        return None
    return data


def store_unique(file_data : bytes,  # File data to store
                 file_dir  : str,    # Directory to store file
                 file_name : str     # Name of the file.
                 ) -> None:
    """Store a packet atomically within the shared count and byte quotas.

    Serialize quota checks and publication across concurrent qrexec calls.
    Discard new packets when full; never overwrite queued packets.
    """
    ensure_dir(f'{file_dir}/')

    with open(f'{file_dir}/.writer.lock', 'a') as lock:
        # Wait for exclusive access and hold it through quota checks and writing,
        # preventing concurrent writers from exceeding quotas or reusing a name.
        fcntl.flock(lock, fcntl.LOCK_EX)

        filename = next_buffer_filename(file_dir, file_name, len(file_data))
        if filename is None:
            return

        write_buffer_file(file_dir, filename, file_data)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                    Main                                   │
# └───────────────────────────────────────────────────────────────────────────┘

def main() -> None:
    """Store data from STDIN to unique file for Relay/Receiver Program.

    To prevent adversaries from delivering malicious binaries to DestinationVM,
    this utility encodes received raw bytes with Base85, that is decoded by the
    Receiver Program prior to further authentication.
    """
    data = read_qrexec_record()
    if data is None:
        return

    store_unique(file_data = base64.b85encode(data),
                 file_dir  = QubesDir.BUFFER_FILE_DIR.value,
                 file_name = QubesFile.BUFFER_FILE_NAME.value)


if __name__ == '__main__':
    main()
