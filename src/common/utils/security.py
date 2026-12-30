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
import subprocess

from pathlib import Path

from src.common.statics import DataDir, ProgramID
from src.common.utils.io import get_working_dir
from src.common.utils.io_replay import FILE_CACHE_DIR_NAME, INCOMING_DIR_NAME, OUTGOING_DIR_NAME


def _read_memory_info(field: str, memory_kind: str) -> int:
    """Read a RAM measurement in KiB from Linux."""
    try:
        with Path('/proc/meminfo').open() as meminfo:
            for line in meminfo:
                if line.startswith(f'{field}:'):
                    return int(line.split()[1])
        raise ValueError(f'Missing {field}.')
    except (OSError, ValueError, IndexError) as exc:
        raise RuntimeError(f'Unable to check {memory_kind} memory.') from exc


def get_available_memory() -> int:
    """Return the system's available RAM in KiB."""
    return _read_memory_info('MemAvailable', 'available')


def get_total_memory() -> int:
    """Return the system's total usable RAM in KiB."""
    return _read_memory_info('MemTotal', 'total')


def _shred_file(file_path: Path) -> bool:
    """Overwrite a file with `shred` and return True when it is gone."""
    try:
        result = subprocess.Popen(['shred', '-n', '3', '-z', '-u', str(file_path)]).wait()
    except OSError:
        return not file_path.is_file()

    if result == 0 and file_path.exists():
        try:
            file_path.unlink(missing_ok=True)
        except OSError:
            return False

    return result == 0 and not file_path.is_file()


def shred_file(file_path: str | Path) -> bool:
    """Overwrite and remove a single file with `shred`."""
    path = Path(file_path)
    if not path.is_file():
        return True

    return _shred_file(path)


def _shred_tree(directory: Path) -> None:
    """Overwrite all files under `directory`, raising OSError on failure."""
    if not directory.exists():
        return

    for path in sorted(directory.rglob('*')):
        if path.is_file():
            if not _shred_file(path):
                raise OSError(f'Wipe failed: Could not securely delete {path}.')


def _cwd_within(directory: Path) -> bool:
    """Return True when the current working directory is inside `directory`."""
    try:
        current_dir = Path.cwd().resolve()
    except FileNotFoundError:
        return False

    try:
        current_dir.relative_to(directory.resolve())
        return True
    except ValueError:
        return False


def shred_databases(software_operation: ProgramID) -> None:
    """Shred local TFC data, remove its directories, and raise any cleanup errors."""
    if software_operation == ProgramID.RX:
        _shred_receiver_data()
        return

    working_dir = Path(get_working_dir())
    _shred_tree(working_dir)

    if _cwd_within(working_dir):
        os.chdir(working_dir.parent)

    try:
        shutil.rmtree(working_dir)
    except FileNotFoundError:
        pass


def _shred_receiver_data() -> None:
    """Shred Receiver files while preserving co-located Transmitter and Relay data."""
    working_dir = Path(get_working_dir())
    user_data   = working_dir / DataDir.USER_DATA

    for path in sorted(user_data.glob('*')):
        if path.name.startswith(('rx_', '.rx_')) and path.is_file():
            if not _shred_file(path):
                raise OSError(f'Wipe failed: Could not securely delete {path}.')

    directories = [working_dir / name / ProgramID.RX
                   for name in (OUTGOING_DIR_NAME, INCOMING_DIR_NAME, FILE_CACHE_DIR_NAME)]
    directories.extend([Path(DataDir.RECEIVED_FILES), Path(DataDir.EXPORTED_LOGS)])
    for directory in directories:
        _shred_tree(directory)
        try:
            shutil.rmtree(directory)
        except FileNotFoundError:
            pass
