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
import os

from pathlib import Path
from typing import BinaryIO, Iterable, Optional as O

from nacl.exceptions import CryptoError

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.exceptions import CheckInputError, SoftError, ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DatagramHeader, FieldLength, KeyLength, ProgramID, QubesLimits, RelayCommand, ReplayLimits
from src.common.types_custom import BoolCachePacket, BoolRequireResends, IntAutoreplayTimes
from src.common.utils.encoding import int_to_bytes
from src.common.utils.io import get_working_dir
from src.common.utils.replay_validation import cached_packet_size_limit, validate_cached_packet
from src.common.utils.strings import separate_header
from src.datagrams.tx_rp.command.setup_profiles import DatagramRelaySetupProfiles


CACHE_ENCRYPTION_OVERHEAD = KeyLength.XCHACHA20_NONCE + CryptoVarLength.POLY1305_TAG


COUNTER_FILE_NAME     = '.packet_counter'
OUTGOING_DIR_NAME     = 'outgoing_datagrams'
INCOMING_DIR_NAME     = 'incoming_datagrams'
FILE_CACHE_DIR_NAME   = 'received_files_cache'
PACKET_FILE_SUFFIX    = '.pkt'
PACKET_HISTORY_SUFFIX = '.pkt.meta'

RELAY_SETUP_PACKET_HEADER = (DatagramHeader.RELAY_COMMAND
                             + RelayCommand.ONION_SERVICE_SETUP_PROFILES)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Shared Utils                                │
# └───────────────────────────────────────────────────────────────────────────┘

def encrypt_relay_cache(namespace  : str,
                        data       : bytes,
                        buffer_key : O[BufferKey],
                        ) -> bytes:
    """Encrypt Relay cache content, requiring its bootstrap key before disk writes."""
    if namespace != ProgramID.RP:
        return data
    if buffer_key is None:
        raise SoftError('Relay storage key has not arrived.', output=False)
    return buffer_key.encrypt_and_sign(data)


def decrypt_relay_cache(namespace  : str,
                        data       : bytes,
                        buffer_key : O[BufferKey],
                        ) -> bytes:
    """Authenticate Relay cache content without accepting plaintext fallback."""
    if namespace != ProgramID.RP:
        return data
    if buffer_key is None:
        raise SoftError('Relay storage key has not arrived.', output=False)
    try:
        return buffer_key.auth_and_decrypt(data)
    except (CryptoError, ValidationError) as error:
        raise ValueError('Invalid encrypted Relay cache.') from error


def _packet_file_name(packet_number: int) -> str:
    """Return the zero-padded cache file name for a packet number."""
    return f'{packet_number:020d}{PACKET_FILE_SUFFIX}'


def _packet_number_from_name(file_name: str) ->O[int]:
    """Return the packet number encoded in a cache file name, if valid."""
    if not file_name.endswith(PACKET_FILE_SUFFIX):
        return None
    number = file_name[:-len(PACKET_FILE_SUFFIX)]
    if not number.isascii() or not number.isdecimal() or len(number) > 20:
        return None
    packet_number = int(number)
    return packet_number if 0 < packet_number < 2 ** (8 * FieldLength.ENCODED_INTEGER) else None


def _ensure_dir(path: Path) -> Path:
    """Create a directory and return its path."""
    path.mkdir(parents=True, exist_ok=True)
    return path


def _namespace_dir(directory_name: str, namespace: str) -> Path:
    """Create and return a named cache directory for a program namespace."""
    return _ensure_dir(Path(get_working_dir()) / directory_name / namespace)


def outgoing_datagram_dir(namespace: str) -> Path:
    """Return the outgoing datagram cache directory for a program namespace."""
    return _namespace_dir(OUTGOING_DIR_NAME, namespace)


def incoming_datagram_dir(namespace: str) -> Path:
    """Return the received datagram cache directory for a program namespace."""
    return _namespace_dir(INCOMING_DIR_NAME, namespace)


def received_file_cache_dir(namespace: str) -> Path:
    """Return the legacy incoming file cache directory for clearing old copies."""
    return _namespace_dir(FILE_CACHE_DIR_NAME, namespace)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Storage                                  │
# └───────────────────────────────────────────────────────────────────────────┘

def _clear_cached_files(cache_dir: Path, *, preserved_names: tuple[str, ...] = ()) -> int:
    """Remove files from a cache directory, preserving selected file names."""
    cleared_files = 0

    for path in cache_dir.iterdir():
        if not path.is_file() or path.name in preserved_names:
            continue
        path.unlink(missing_ok=True)
        cleared_files += 1

    return cleared_files


def allocate_packet_number(namespace: str, buffer_key: O[BufferKey] = None) -> int:
    """Allocate a wire-sized packet number, preserving invalid or exhausted counters."""
    if namespace == ProgramID.RP and buffer_key is None:
        raise SoftError('Relay storage key has not arrived.', output=False)

    cache_dir    = outgoing_datagram_dir(namespace)
    counter_path = cache_dir / COUNTER_FILE_NAME

    max_packet_number  = 2 ** (8 * FieldLength.ENCODED_INTEGER) - 1
    max_counter_length = len(str(max_packet_number))

    with open(counter_path, 'a+b') as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        handle.seek(0)
        read_limit = max_counter_length + (CACHE_ENCRYPTION_OVERHEAD if namespace == ProgramID.RP else 0)
        current    = handle.read(read_limit + 1)
        if current:
            try:
                current = decrypt_relay_cache(namespace, current, buffer_key)
            except ValueError as error:
                raise SoftError('Error: Stored packet counter is invalid.', clear_before=True) from error
        if current:
            if not current.isdigit() or len(current) > max_counter_length:
                raise SoftError('Error: Stored packet counter is invalid.', clear_before=True)
            current_number = int(current)
            if current != str(current_number).encode():
                raise SoftError('Error: Stored packet counter has extra leading zeros.', clear_before=True)
        else:
            current_number = max(packet_numbers_from_cache(namespace), default=0)

        if current_number >= max_packet_number:
            raise SoftError('Error: Packet counter is invalid or exhausted.', clear_before=True)

        next_number = current_number + 1
        handle.seek(0)
        handle.truncate()
        handle.write(encrypt_relay_cache(namespace, str(next_number).encode(), buffer_key))
        handle.flush()
        os.fsync(handle.fileno())
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    return next_number


def make_numbered_packet(packet_number: int, payload: bytes) -> bytes:
    """Prefix a packet number to raw datagram payload bytes."""
    return int_to_bytes(packet_number) + payload


def cache_outgoing_packet(namespace     : str,
                          packet_number : int,
                          packet        : bytes,
                          buffer_key    : O[BufferKey] = None,
                          ) -> None:
    """Persist a numbered outgoing packet and trim the cache."""
    packet = encrypt_relay_cache(namespace, packet, buffer_key)

    cache_dir   = outgoing_datagram_dir(namespace)
    packet_path = cache_dir / _packet_file_name(packet_number)

    with open(packet_path, 'wb+') as handle:
        handle.write(packet)
        handle.flush()
        os.fsync(handle.fileno())

    trim_packet_cache(cache_dir, ReplayLimits.OUTGOING_DATAGRAM_CACHE_SIZE)


def cache_incoming_packet(namespace     : str,
                          packet_number : int,
                          packet        : bytes,
                          buffer_key    : O[BufferKey] = None,
                          ) -> None:
    """Persist diagnostic packets while excluding bootstrap keys and malformed setup.

    Profile setup records are encrypted under the separately delivered Relay key.
    Validate their encrypted framing before putting them in the cache.
    """
    if namespace == ProgramID.RP:
        key_headers = (DatagramHeader.LOCAL_KEY, DatagramHeader.RELAY_BUFFER_KEY)
        if packet.startswith(key_headers, FieldLength.ENCODED_INTEGER):
            return
        if packet.startswith(RELAY_SETUP_PACKET_HEADER, FieldLength.ENCODED_INTEGER):
            payload = packet[FieldLength.ENCODED_INTEGER + len(RELAY_SETUP_PACKET_HEADER):]
            try:
                DatagramRelaySetupProfiles.validate_cached_payload(payload)
            except (ValidationError, ValueError):
                return

    packet = encrypt_relay_cache(namespace, packet, buffer_key)

    cache_dir   = incoming_datagram_dir(namespace)
    packet_path = cache_dir / _packet_file_name(packet_number)

    with open(packet_path, 'wb+') as handle:
        handle.write(packet)
        handle.flush()
        os.fsync(handle.fileno())

    trim_packet_cache(cache_dir, ReplayLimits.OUTGOING_DATAGRAM_CACHE_SIZE)


def trim_packet_cache(cache_dir: Path, max_packets: int) -> None:
    """Trim cached packet files to the most recent `max_packets` entries."""
    packet_files = sorted(
        (path for path in cache_dir.iterdir() if _packet_number_from_name(path.name) is not None),
        key=lambda path: path.name,
    )

    while len(packet_files) > max_packets:
        oldest = packet_files.pop(0)
        oldest.unlink(missing_ok=True)


def should_cache_gateway_packets(require_resends  : BoolRequireResends,
                                 autoreplay_times : IntAutoreplayTimes = IntAutoreplayTimes(1),
                                 *,
                                 manual_resends   : bool               = False,
                                 ) -> BoolCachePacket:
    """Return True when outgoing gateway packets must be cached on disk."""
    return BoolCachePacket(manual_resends or require_resends or autoreplay_times > 1)


def clear_cached_send_data(namespace: str) -> int:
    """Remove cached outgoing replay packets while preserving the packet counter."""
    return _clear_cached_files(outgoing_datagram_dir(namespace), preserved_names=(COUNTER_FILE_NAME,))


def clear_cached_receive_data(namespace: str, *, clear_files: bool) -> int:
    """Remove cached incoming packets and optional Relay-side file ciphertexts."""
    cleared_files = _clear_cached_files(incoming_datagram_dir(namespace))

    if clear_files:
        cache_dir  = received_file_cache_dir(namespace)
        cache_lock = os.open(cache_dir, os.O_RDONLY)
        try:
            fcntl.flock(cache_lock, fcntl.LOCK_EX)
            cleared_files += _clear_cached_files(cache_dir)
            for contact_dir in cache_dir.iterdir():
                if contact_dir.is_dir() and not contact_dir.is_symlink():
                    cleared_files += _clear_cached_files(contact_dir)
        finally:
            os.close(cache_lock)

    return cleared_files


def clear_packet_cache(namespace: str) -> int:
    """Delete packet history, replay ciphertext and received-file recovery copies.

    Retain the outgoing packet counter so clearing cannot reuse packet numbers.
    """
    cleared_files = clear_cached_send_data(namespace)
    return cleared_files + clear_cached_receive_data(namespace, clear_files=True)


def clear_packet_history(namespace: str) -> int:
    """Remove display-safe packet history without deleting replay ciphertext."""
    cleared_files = 0
    for cache_dir in (outgoing_datagram_dir(namespace), incoming_datagram_dir(namespace)):
        try:
            paths = list(cache_dir.iterdir())
        except OSError:
            continue
        for path in paths:
            if path.is_file() and path.name.endswith(PACKET_HISTORY_SUFFIX):
                try:
                    path.unlink(missing_ok=True)
                    cleared_files += 1
                except OSError:
                    continue
    return cleared_files


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                 Retrieval                                 │
# └───────────────────────────────────────────────────────────────────────────┘

def split_numbered_packet(packet: bytes) -> tuple[int, bytes]:
    """Return the packet number and the raw datagram payload."""
    packet_number_bytes, payload = separate_header(packet, FieldLength.ENCODED_INTEGER)
    return int.from_bytes(packet_number_bytes), payload


def _cached_packet_read_limit(file: BinaryIO, namespace: str) -> int:
    """Check the opened cache file against transport and wire-header budgets."""
    # Reject files above the transport budget without reading their contents.
    max_bytes: int = (QubesLimits.RELAY_RECORD_BYTES if namespace == ProgramID.TX
                      else QubesLimits.RECEIVER_RECORD_BYTES)
    file_size = os.fstat(file.fileno()).st_size
    if file_size > max_bytes:
        raise ValueError('Cached packet exceeds the transport size limit.')

    # Use the wire header to tighten fixed-packet and file-fragment budgets.
    prefix    = file.read(CompoundFieldLength.NUMBERED_RELAY_COMMAND_HEADER)
    max_bytes = cached_packet_size_limit(namespace, prefix)
    if file_size > max_bytes:
        raise ValueError('Cached packet exceeds its datagram size limit.')
    return max_bytes


def _read_cached_outgoing_packet(namespace   : str,
                                 packet_path : Path,
                                 buffer_key  : O[BufferKey],
                                 ) -> bytes:
    """Read one bounded cache record from the same handle used to check its size."""
    if namespace == ProgramID.RP:
        max_bytes = QubesLimits.RECEIVER_RECORD_BYTES + CACHE_ENCRYPTION_OVERHEAD
        with open(packet_path, 'rb') as file:
            if os.fstat(file.fileno()).st_size > max_bytes:
                raise ValueError('Cached packet exceeds the transport size limit.')
            data = file.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError('Cached packet exceeds the transport size limit.')
        packet = decrypt_relay_cache(namespace, data, buffer_key)
        if len(packet) > cached_packet_size_limit(namespace, packet):
            raise ValueError('Cached packet exceeds its datagram size limit.')
        return packet

    with open(packet_path, 'rb') as file:
        max_bytes = _cached_packet_read_limit(file, namespace)
        file.seek(0)
        packet = file.read(max_bytes + 1)

    # Reject growth after the initial file-size check.
    if len(packet) > max_bytes:
        raise ValueError('Cached packet exceeds its datagram size limit.')
    return packet


def load_cached_outgoing_packet(namespace     : str,
                                packet_number : int,
                                buffer_key    : O[BufferKey] = None,
                                ) -> bytes:
    """Load and validate a cached wire packet before handing it to a gateway."""
    packet_path = outgoing_datagram_dir(namespace) / _packet_file_name(packet_number)
    try:
        packet = _read_cached_outgoing_packet(namespace, packet_path, buffer_key)
        validate_cached_packet(namespace, packet_number, packet)
    except FileNotFoundError:
        raise SoftError(f'Error: Outgoing packet {packet_number} was not cached.', clear_before=True)
    except (OSError, ValueError, KeyError, CheckInputError, ValidationError) as error:
        raise SoftError(f'Error: Outgoing packet {packet_number} cache entry is invalid.', clear_before=True) from error
    return packet


def packet_numbers_from_cache(namespace: str) -> list[int]:
    """Return cached outgoing packet numbers in ascending order."""
    numbers = []
    for path in outgoing_datagram_dir(namespace).iterdir():
        packet_number = _packet_number_from_name(path.name)
        if packet_number is not None:
            numbers.append(packet_number)
    return sorted(numbers)


def format_missing_packet_numbers(packet_numbers: Iterable[int]) -> str:
    """Format missing packet numbers for warning output."""
    return ', '.join(str(number) for number in sorted(set(packet_numbers)))
