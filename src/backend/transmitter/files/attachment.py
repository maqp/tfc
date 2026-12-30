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

from pathlib import Path

from src.common.statics import DataDir, DBName, LOGIN_DATABASE_MARKER, ProgramID, RelayLimits, TFCDatabaseFileName
from src.common.utils.io import get_working_dir


def is_database_filename(name: str) -> bool:
    """Recognize protected store names, including temporary/rekey files."""
    database_names: set[str] = set(TFCDatabaseFileName)
    for program in ProgramID:
        for database in DBName:
            database_names.add(f'{program}_{database}')

    return any(name == database or name.startswith(f'{database}_') for database in database_names)


def reject_database_file(path: Path) -> None:
    """Reject protected names in either the selection or its symlink target."""
    if is_database_filename(path.name) or is_database_filename(path.resolve().name):
        raise RuntimeError("Error: Can't send TFC database.")


def read_attachment(path: Path) -> bytes:
    """Read a validated attachment, rejecting database names, aliases, and markers.

    Bind the read to the resolved regular-file identity checked before opening.
    Compare that handle with stores in the working database directory and with
    named database backups beside the attachment, so aliases cannot hide them.
    """
    reject_database_file(path)
    resolved_path = path.resolve(strict=True)
    reject_database_file(resolved_path)
    selected_stat = resolved_path.stat(follow_symlinks=False)

    with open(resolved_path, 'rb') as attachment:
        opened_stat = os.fstat(attachment.fileno())
        if not os.path.samestat(selected_stat, opened_stat):
            raise RuntimeError('Selected file changed before it could be read. Please select it again.')

        # Bound raw input before compression using the existing Relay file budget.
        max_size = RelayLimits.MAX_FILE_SIZE
        if opened_stat.st_size > max_size:
            raise RuntimeError(f'Error: File is too large (maximum {max_size // 1024 ** 2} MiB).')

        database_dir = Path(get_working_dir()) / DataDir.USER_DATA
        for directory in {database_dir, resolved_path.parent}:
            try:
                database_paths = list(directory.iterdir())
            except FileNotFoundError:
                continue

            for database_path in database_paths:
                if not is_database_filename(database_path.name):
                    continue
                try:
                    database_stat = database_path.stat()
                except FileNotFoundError:
                    # Atomic database replacement can retire a temp during the scan.
                    continue
                if os.path.samestat(opened_stat, database_stat):
                    raise RuntimeError("Error: Can't send TFC database.")

        # Limit allocation even if the selected file grows after the size check.
        file_data = attachment.read(max_size + 1)
        if len(file_data) > max_size:
            raise RuntimeError(f'Error: File is too large (maximum {max_size // 1024 ** 2} MiB).')
        if LOGIN_DATABASE_MARKER in file_data:
            raise RuntimeError("Error: Can't send TFC database.")
        return file_data
