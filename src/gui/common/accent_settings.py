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

---

Store Receiver and Relay accent colors in local GUI settings files.
"""

import json
import os

from pathlib import Path
from typing import Optional as O

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.common.statics import DataDir, ProgramID
from src.common.utils.io import read_bounded_file
from src.common.utils.io_replay import CACHE_ENCRYPTION_OVERHEAD, decrypt_relay_cache, encrypt_relay_cache
from src.gui.common.theme.colors import ACCENT, parse_hex_color


RECEIVER_GUI_SETTINGS_PATH = Path(DataDir.USER_DATA) / '.rx_gui_settings.json'
RELAY_GUI_SETTINGS_PATH    = Path(DataDir.USER_DATA) / '.relay_gui_settings.json'

ACCENT_COLOR_KEY = 'accent_color'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

def _valid_accent_color(color   : object,
                        default : str,
                        ) -> str:
    """Return a valid accent color, using the TFC accent as final fallback."""
    valid_default = parse_hex_color(default, ACCENT) or ACCENT
    return parse_hex_color(color, valid_default) or valid_default


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def load_cached_accent_color(path       : Path,
                             default    : str          = ACCENT,
                             buffer_key : O[BufferKey] = None,
                             ) -> str:
    """Return a validated accent color from a program-local JSON cache."""
    if path == RELAY_GUI_SETTINGS_PATH and buffer_key is None:
        return _valid_accent_color(default, ACCENT)
    record = _load_json_record(path, buffer_key)
    return _valid_accent_color(record.get(ACCENT_COLOR_KEY), default)


def save_cached_accent_color(path         : Path,
                             accent_color : str,
                             buffer_key   : O[BufferKey] = None,
                             ) -> str:
    """Try to save the accent setting and return the validated color."""
    saved_color = _valid_accent_color(accent_color, ACCENT)
    if path == RELAY_GUI_SETTINGS_PATH and buffer_key is None:
        return saved_color
    record = _load_json_record(path, buffer_key)
    record[ACCENT_COLOR_KEY] = saved_color

    _write_json_record(path, record, buffer_key)
    return saved_color


def _load_json_record(path: Path, buffer_key: O[BufferKey]) -> dict[str, object]:
    """Load a JSON object while treating absent or corrupt caches as empty."""
    # Read and decode the cache without making GUI startup depend on it.
    try:
        data = read_bounded_file(path, 16 * 1024 + CACHE_ENCRYPTION_OVERHEAD)
        namespace = ProgramID.RP if path == RELAY_GUI_SETTINGS_PATH else ProgramID.RX
        serialized_record = decrypt_relay_cache(namespace, data, buffer_key).decode()
        record = json.loads(serialized_record)
    except (OSError, ValueError, RecursionError):
        return {}

    return record if isinstance(record, dict) else {}


def _write_json_record(path       : Path,
                       record     : dict[str, object],
                       buffer_key : O[BufferKey],
                       ) -> None:
    """Best-effort atomic cache update without making GUI operation depend on disk."""
    temporary_path = path.with_name(f'.{path.name}.{os.getpid()}.tmp')

    # Write the complete record beside the cache before replacing the old file.
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        serialized_record = json.dumps(record,
                                       indent    = 2,
                                       sort_keys = True)
        if path == RELAY_GUI_SETTINGS_PATH:
            data = encrypt_relay_cache(ProgramID.RP, serialized_record.encode(), buffer_key)
            temporary_path.write_bytes(data)
        else:
            temporary_path.write_text(serialized_record, encoding='utf-8')
        os.replace(temporary_path, path)
    except OSError:
        # Discard a partial update; accent persistence must not interrupt the GUI.
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
