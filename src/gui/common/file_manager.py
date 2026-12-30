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

Open a desktop file manager with one existing file selected.
"""

import json
import shutil
import subprocess
import sys

from pathlib import Path
from typing import Optional as O


FILE_MANAGER_DBUS_NAME   = 'org.freedesktop.FileManager1'
FILE_MANAGER_DBUS_PATH   = '/org/freedesktop/FileManager1'
FILE_MANAGER_SHOW_METHOD = 'org.freedesktop.FileManager1.ShowItems'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def reveal_file_in_manager(file_path: str | Path) -> bool:
    """Select an existing file in its parent directory without opening it."""
    # Get the file's absolute path and confirm it exists.
    try:
        resolved_path = Path(file_path).expanduser().resolve()
    except OSError:
        return False

    if not resolved_path.is_file():
        return False

    # Select the file with the best command available on this system.
    command = _file_manager_command(resolved_path)
    if command is None:
        return False

    return _start_file_manager(command)


def open_file_in_disposable_vm(file_path: Path) -> bool:
    """Launch the Qubes view-only command directly without invoking a shell."""
    try:
        if not file_path.is_file():
            return False

        subprocess.Popen(['qvm-open-in-dvm', '--view-only', '--', str(file_path)],
                         stdin             = subprocess.DEVNULL,
                         stdout            = subprocess.DEVNULL,
                         stderr            = subprocess.DEVNULL,
                         start_new_session = True)
    except OSError:
        return False

    return True


def _file_manager_command(file_path: Path) -> O[list[str]]:
    """Choose the platform command that selects the file in its directory."""
    # Use the native selection commands on macOS and Windows.
    if sys.platform == 'darwin':
        return ['open', '-R', str(file_path)]
    if sys.platform.startswith('win'):
        return ['explorer.exe', '/select,', str(file_path)]

    return _linux_file_manager_command(file_path)


def _linux_file_manager_command(file_path: Path) -> O[list[str]]:
    """Choose an available Linux file-manager command for the file."""
    # Let the desktop's standard file-manager service select the file.
    gdbus = shutil.which('gdbus')
    if gdbus is not None:
        return _gdbus_file_manager_command(gdbus, file_path)

    # Try file managers with a direct file-selection option.
    for executable_name in ('nautilus', 'dolphin'):
        executable = shutil.which(executable_name)
        if executable is not None:
            return [executable, '--select', str(file_path)]

    # Opening the directory is the last fallback when selection is unavailable.
    xdg_open = shutil.which('xdg-open')
    if xdg_open is not None:
        return [xdg_open, str(file_path.parent)]

    return None


def _gdbus_file_manager_command(gdbus_executable : str,
                                file_path        : Path,
                                ) -> list[str]:
    """Build a desktop file-manager request that selects the file."""
    # Format the file location and launch identifier expected by gdbus.
    uri_array = json.dumps([file_path.as_uri()])

    return [gdbus_executable,
            'call',
            '--session',
            '--dest',        FILE_MANAGER_DBUS_NAME,
            '--object-path', FILE_MANAGER_DBUS_PATH,
            '--method',      FILE_MANAGER_SHOW_METHOD,
            uri_array,
            '']


def _start_file_manager(command: list[str]) -> bool:
    """Start one detached file-manager command without invoking a shell."""
    # Keep the desktop process independent and disconnect it from TFC's streams.
    try:
        subprocess.Popen(command,
                         stdin             = subprocess.DEVNULL,
                         stdout            = subprocess.DEVNULL,
                         stderr            = subprocess.DEVNULL,
                         start_new_session = True)
    except OSError:
        return False

    return True
