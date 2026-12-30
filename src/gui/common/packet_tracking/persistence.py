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
from heapq import nlargest
from pathlib import Path
from typing import Optional as O, TypeAlias

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent
from src.common.statics import FieldLength, ProgramID
from src.common.utils.io import read_bounded_file
from src.common.utils.io_replay import (CACHE_ENCRYPTION_OVERHEAD, decrypt_relay_cache, encrypt_relay_cache,
                                       incoming_datagram_dir, outgoing_datagram_dir, PACKET_HISTORY_SUFFIX)
from src.gui.common.packet_tracking.models import DEFAULT_PACKET_HISTORY_LIMIT, packet_tracking_row_from_event, PacketTrackingRow


PACKET_TRACKING_METADATA_SUFFIX = PACKET_HISTORY_SUFFIX

JSONRecord: TypeAlias = dict[str, object]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def persist_packet_tracking_event(namespace  : str,
                                  event      : PacketTrackingEvent,
                                  *,
                                  max_rows   : int          = DEFAULT_PACKET_HISTORY_LIMIT,
                                  buffer_key : O[BufferKey] = None,
                                  ) -> None:
    """Persist one display-safe packet-tracking row beside replay-cache data."""
    if namespace == ProgramID.RP and buffer_key is None:
        return
    if event.packet_id is None and event.status is not PacketStatus.CORRUPT:
        return

    try:
        cache_dir = _cache_dir_for_direction(namespace, event.direction)
        path      = _metadata_path(cache_dir, event)

        # Replace an earlier unknown-ID record once its exact packet ID is known.
        if event.packet_id is not None and event.correlation_id is not None:
            _remove_unknown_metadata_for_correlation(cache_dir,
                                                     event.direction,
                                                     event.correlation_id,
                                                     namespace,
                                                     buffer_key)

        existing_row = _row_from_record(_load_json_record(path, namespace, buffer_key))
        row          = packet_tracking_row_from_event(event, existing_row)

        # Merge the newest event state and bound the display-only sidecar history.
        _write_json_atomically(path, _row_record(event.direction, row, event.correlation_id), namespace, buffer_key)
        _trim_metadata_cache(path, max_rows)
    except OSError:
        # Packet transmission must continue if optional display metadata cannot be stored.
        return


def load_persisted_packet_tracking_rows(namespace  : str,
                                        direction  : PacketDirection,
                                        *,
                                        max_rows   : int          = DEFAULT_PACKET_HISTORY_LIMIT,
                                        buffer_key : O[BufferKey] = None,
                                        ) -> list[PacketTrackingRow]:
    """Load display-safe packet-tracking rows restored from sidecar metadata."""
    rows: list[PacketTrackingRow] = []
    if max_rows <= 0 or (namespace == ProgramID.RP and buffer_key is None):
        return rows

    try:
        cache_dir = _cache_dir_for_direction(namespace, direction)
        # Bound decoding to retained history before applying the requested row limit.
        metadata_paths = (path for path in cache_dir.iterdir()
                          if path.name.endswith(PACKET_TRACKING_METADATA_SUFFIX))
        paths = nlargest(max(max_rows, DEFAULT_PACKET_HISTORY_LIMIT), metadata_paths, key=_metadata_path_sort_key)
    except OSError:
        return rows

    for path in paths:
        record = _load_json_record(path, namespace, buffer_key)
        if record.get('direction') != direction.value:
            continue

        row = _row_from_record(record)
        if row is not None:
            rows.append(row)

    rows.sort(key=_row_sort_key)
    return rows[-max_rows:]


def _cache_dir_for_direction(namespace : str,
                             direction : PacketDirection,
                             ) -> Path:
    """Return the replay-cache directory that owns metadata for a stream."""
    if direction in (PacketDirection.TX_TO_RELAY, PacketDirection.RELAY_TO_DESTINATION):
        return outgoing_datagram_dir(namespace)
    return incoming_datagram_dir(namespace)


def _metadata_path(cache_dir : Path,
                   event     : PacketTrackingEvent,
                   ) -> Path:
    """Return the sidecar path for an event."""
    if event.packet_id is not None:
        return cache_dir / f'{event.packet_id:020d}{PACKET_TRACKING_METADATA_SUFFIX}'

    ts = event.timestamp.strftime('%Y%m%d%H%M%S%f')
    return cache_dir / f'unknown-{event.direction.value}-{ts}{PACKET_TRACKING_METADATA_SUFFIX}'


def _row_record(direction      : PacketDirection,
                row            : PacketTrackingRow,
                correlation_id : O[bytes] = None,
                ) -> JSONRecord:
    """Return a JSON-safe packet row record."""
    record: JSONRecord = {
        'direction'         : direction.value,
        'packet_id'         : row.packet_id,
        'timestamp'         : row.timestamp.isoformat(),
        'packet_type'       : row.packet_type,
        'traffic_direction' : row.direction,
        'nick'              : row.nick,
        'src_dst'           : row.src_dst,
        'status'            : row.status,
        'progress'          : row.progress,
        'shadow_row'        : row.shadow_row,
        'corrupt_row'       : row.corrupt_row,
    }
    if correlation_id is not None:
        record['correlation_id'] = correlation_id.hex()

    return record


def _row_from_record(record: JSONRecord) -> O[PacketTrackingRow]:
    """Return a packet row from a sidecar record."""
    timestamp_value = record.get('timestamp')
    if not isinstance(timestamp_value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(timestamp_value)
    except ValueError:
        return None

    packet_id = record.get('packet_id')
    if packet_id is not None:
        if not isinstance(packet_id, int) or isinstance(packet_id, bool):
            return None
        if not 0 < packet_id < 2 ** (8 * FieldLength.ENCODED_INTEGER):
            return None

    return PacketTrackingRow(packet_id   = packet_id,
                             timestamp   = timestamp,
                             packet_type = _safe_text(record.get('packet_type')),
                             direction   = _safe_text(record.get('traffic_direction')),
                             nick        = _safe_text(record.get('nick')),
                             src_dst     = _safe_text(record.get('src_dst')),
                             status      = _safe_text(record.get('status'), default='Queued'),
                             progress    = _safe_text(record.get('progress')),
                             shadow_row  = bool(record.get('shadow_row')),
                             corrupt_row = bool(record.get('corrupt_row')))


def _safe_text(value: object, *, default: str = '') -> str:
    """Return a bounded display string for a metadata field."""
    if not isinstance(value, str):
        return default
    return value[:256]


def _load_json_record(path       : Path,
                      namespace  : str,
                      buffer_key : O[BufferKey],
                      ) -> JSONRecord:
    """Load one JSON sidecar record."""
    try:
        data = read_bounded_file(path, 16 * 1024 + CACHE_ENCRYPTION_OVERHEAD)
        value: object = json.loads(decrypt_relay_cache(namespace, data, buffer_key).decode())
    except (OSError, ValueError, RecursionError):
        return {}

    if not isinstance(value, dict):
        return {}

    # The JSON decoder creates string keys for objects.
    return value


def _write_json_atomically(path       : Path,
                           record     : JSONRecord,
                           namespace  : str,
                           buffer_key : O[BufferKey],
                           ) -> None:
    """Write one JSON record with atomic replacement."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f'.{path.name}.{os.getpid()}.tmp')

    # Replace the completed sidecar in one filesystem operation so readers never
    # observe a partially serialized record.
    serialized_record = json.dumps(record, sort_keys=True, separators=(',', ':'))
    data = encrypt_relay_cache(namespace, serialized_record.encode(), buffer_key)
    tmp_path.write_bytes(data)
    os.replace(tmp_path, path)


def _trim_metadata_cache(written_path: Path, max_rows: int) -> None:
    """Keep sidecar metadata bounded independently from packet ciphertext files."""
    metadata_files = [path for path in written_path.parent.iterdir()
                      if path.name.endswith(PACKET_TRACKING_METADATA_SUFFIX)]
    if len(metadata_files) <= max_rows:
        return
    metadata_files.sort(key=lambda path: _metadata_path_sort_key(path, written_path))

    for path in metadata_files[:len(metadata_files) - max_rows]:
        path.unlink(missing_ok=True)


def _remove_unknown_metadata_for_correlation(cache_dir      : Path,
                                             direction      : PacketDirection,
                                             correlation_id : bytes,
                                             namespace      : str,
                                             buffer_key     : O[BufferKey],
                                             ) -> None:
    """Remove an unknown-ID sidecar that has been reconciled to an exact packet ID."""
    correlation_id_hex = correlation_id.hex()
    for path in cache_dir.iterdir():
        is_unknown_record = path.name.startswith('unknown-')
        is_metadata_file  = path.name.endswith(PACKET_TRACKING_METADATA_SUFFIX)
        if not is_unknown_record or not is_metadata_file:
            continue

        record = _load_json_record(path, namespace, buffer_key)
        if (record.get('direction') == direction.value
                and record.get('correlation_id') == correlation_id_hex):
            path.unlink(missing_ok=True)


def _metadata_path_sort_key(path: Path, written_path: O[Path] = None) -> tuple[int, bool, str]:
    """Order sidecars by their last observation without decoding the history."""
    # Keep the just-written sidecar ahead of older files that share its modification time.
    return path.stat().st_mtime_ns, path == written_path, path.name


def _row_sort_key(row: PacketTrackingRow) -> tuple[int, str]:
    """Return a stable sort key for restored rows."""
    if row.packet_id is not None:
        return row.packet_id, row.timestamp.isoformat()
    return 0, row.timestamp.isoformat()
