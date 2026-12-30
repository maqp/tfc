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

from pathlib import Path
from tempfile import TemporaryDirectory

from src.common.exceptions import ignored, SoftError
from src.common.statics import DataDir, QubesLimits, WorkingDir
from src.common.types_custom import IntLocalTestProfile


TFC_WORKING_DIR_ENV        = 'TFC_WORKING_DIR'
DEFAULT_LOCAL_TEST_PROFILE = IntLocalTestProfile(1)


def read_bounded_file(path: str | Path, max_bytes: int) -> bytes:
    """Read at most the file's byte budget, including if it grows while open."""
    with open(path, 'rb') as file:
        if os.fstat(file.fileno()).st_size > max_bytes:
            raise ValueError('File exceeds its size limit.')
        # Large database budgets must not cause equally large read allocations.
        data = bytearray()
        while True:
            chunk = file.read(min(1024 * 1024, max_bytes - len(data) + 1))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > max_bytes:
                raise ValueError('File exceeds its size limit.')

    return bytes(data)


def setup_working_dir(local_test_profile: IntLocalTestProfile = DEFAULT_LOCAL_TEST_PROFILE) -> None:
    """Setup the the working directory for TFC."""
    working_dir = _resolve_working_dir(local_test_profile)

    os.environ[TFC_WORKING_DIR_ENV] = working_dir
    ensure_dir(working_dir)
    ensure_private_dir(working_dir)
    ensure_private_dir(DataDir.EXT_BASE_DIR)
    os.chdir(working_dir)


def get_working_dir(local_test_profile: IntLocalTestProfile = DEFAULT_LOCAL_TEST_PROFILE) -> str:
    """Get the working directory for TFC."""
    configured_dir = os.environ.get(TFC_WORKING_DIR_ENV)
    if configured_dir:
        return configured_dir

    return _resolve_working_dir(local_test_profile)


def _resolve_working_dir(local_test_profile: IntLocalTestProfile) -> str:
    """Resolve the working directory from launch flags and platform."""
    profile = int(local_test_profile)
    if profile > 1:
        return f"{os.getenv('HOME')}/.tfc{profile}"

    from src.common.process import platform_is_tails
    working_dir = WorkingDir.TAILS if platform_is_tails() else WorkingDir.NORMAL
    return working_dir


def ensure_dir(directory: str) -> None:
    """Ensure a directory exists.

    This function is run before checking a database exists in the
    specified directory or before storing data into a directory.
    It prevents errors in case the user has for some reason removed
    the directory.
    """
    if not directory.endswith('/'):
        directory += '/'
    name = os.path.dirname(directory)
    if not os.path.exists(name):
        with ignored(FileExistsError):
            try:
                os.makedirs(name)
            except PermissionError:
                pass


def _open_private_dir(directory: str) -> int:
    """Open a private directory without following symlinks in its path.

    Create missing parents privately, but change existing permissions only
    on the requested directory. The caller must close the returned descriptor.
    """
    components = os.path.abspath(directory).split('/')[1:]  # Drop the empty component before the leading '/'.
    flags      = (os.O_RDONLY                               # Open without requesting write access; fchmod can still change permissions.
                  | os.O_DIRECTORY                          # Accept directories only.
                  | os.O_NOFOLLOW)                          # Reject symlinks at every traversed component.

    dir_fd = os.open('/', flags)                            # Anchor traversal at the filesystem root.

    try:
        for component in components:
            if not component:
                continue
            try:
                os.mkdir(component, mode=0o700, dir_fd=dir_fd)   # Request owner-only access for new directories.
            except FileExistsError:
                pass

            child_fd = os.open(component, flags, dir_fd=dir_fd)  # Resolve the name against the already-open parent.
            os.close(dir_fd)                                     # Keep the child open before releasing its parent.
            dir_fd = child_fd

        if os.fstat(dir_fd).st_uid != os.geteuid():
            raise PermissionError(f'Private directory is not owned by this user: {directory}')
        os.fchmod(dir_fd, 0o700)  # Restrict the opened directory itself, even if its path has since been replaced.
    except OSError:
        os.close(dir_fd)  # Release the current descriptor when traversal or permission changes fail.
        raise

    return dir_fd  # Transfer responsibility for closing this descriptor to the caller.


def ensure_private_dir(directory: str) -> None:
    """Create or restrict a runtime data directory to its owner."""
    dir_fd = _open_private_dir(directory)
    os.close(dir_fd)  # Only creation and permission changes were needed; no descriptor escapes this helper.


def private_file_opener(path_to_file: str, flags: int) -> int:
    """Open an owner-only output file for use as Python's `open` opener.

    Refuse symlinks, hard links, and nonregular files. Validate and restrict an
    existing file before truncating it. Use exclusive creation for new outputs.
    """
    directory, filename = os.path.split(os.path.abspath(path_to_file))
    dir_fd              = _open_private_dir(directory)

    truncate = bool(flags & os.O_TRUNC)  # Test whether the caller's flags request erasing existing contents.
    flags    = ((flags & ~os.O_TRUNC)    # Clear the truncation bit until the opened file passes validation.
                | os.O_NOFOLLOW          # Refuse a symlink as the final path component.
                | os.O_NONBLOCK)         # Avoid blocking on a FIFO before the regular-file check can reject it.

    try:
        file_fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)  # Create with owner-only read/write permissions.
    finally:
        os.close(dir_fd)  # The opened file has its own descriptor and no longer needs the parent descriptor.

    try:
        file_stat = os.fstat(file_fd)                  # Inspect the opened file, avoiding a separate path lookup that could race.
        if (not stat.S_ISREG(file_stat.st_mode)        # Reject directories, devices, sockets, and FIFOs.
                or file_stat.st_nlink != 1             # Refuse hard links that could modify another path's contents.
                or file_stat.st_uid != os.geteuid()):  # Refuse files owned by another user.
            raise PermissionError(f'Unsafe private output file: {path_to_file}')
        os.fchmod(file_fd, 0o600)     # Restrict existing files too; os.open's mode only applies when creating a file.
        if truncate:
            os.ftruncate(file_fd, 0)  # Erase old contents only after ownership, type, links, and permissions are checked.
    except OSError:
        os.close(file_fd)
        raise

    return file_fd  # Python's open() takes ownership of this descriptor and closes it with the file object.


def store_unique(file_dir  : str,    # Directory to store file
                 file_name : str,    # Preferred name for the file.
                 file_data : bytes,  # File data to store
                 *,
                 atomic    : bool = False,
                 ) -> str:
    """Store file under a unique filename.

    Add trailing counter .# to ensure buffered packets are read in order.
    Under a caller-held buffer lock, atomic writes publish that name only
    after the complete temporary file has been flushed to disk.
    """
    ensure_private_dir(file_dir)

    prefix     = f'{file_name}.'
    prefix_len = len(prefix)

    file_numbers_str = [f[prefix_len:] for f in os.listdir(file_dir) if f.startswith(prefix)]
    file_numbers_int = [int(n)         for n in file_numbers_str     if n.isdigit()]
    ctr              = max(file_numbers_int, default=-1) + 1
    used_filename    = f'{file_name}.{ctr}'

    # Count the complete counter suffix against this filesystem's byte limit.
    name_max = os.pathconf(file_dir, 'PC_NAME_MAX')
    if 0 <= name_max < len(os.fsencode(used_filename)):
        raise SoftError('Error: File name is too long to store.')

    path = f'{file_dir}/{used_filename}'
    if atomic:
        # Keep the temporary name independent of the attachment's filename limit.
        with TemporaryDirectory(dir=file_dir, prefix='.tfc-') as directory:
            staged_path = os.path.join(directory, 'content')
            with open(staged_path, 'xb', opener=private_file_opener) as staged_file:
                staged_file.write(file_data)
                staged_file.flush()
                os.fsync(staged_file.fileno())
            os.link(staged_path, path)
    else:
        with open(path, 'xb', opener=private_file_opener) as file:
            file.write(file_data)
            file.flush()
            os.fsync(file.fileno())

    return used_filename


def read_oldest_buffer_file(buffer_file_dir  : str,
                            buffer_file_name : str,
                            max_bytes        : int = QubesLimits.BUFFER_FILE_BYTES,
                            ) -> tuple[bytes, str]:
    """Read and remove the oldest buffer file, rejecting oversized records."""
    ensure_dir(buffer_file_dir)

    file_numbers = [f[(len(buffer_file_name) + len('.')):]
                    for f in os.listdir(buffer_file_dir)
                    if f.startswith(buffer_file_name)]
    file_numbers = [n for n in file_numbers if n.isdigit()]
    buffer_files = [f'{buffer_file_name}.{n}' for n in sorted(file_numbers, key=int)]

    try:
        oldest_buffer_file = buffer_files[0]
    except IndexError:
        raise SoftError('No packet was available.', output=False)

    buffer_file_path = f'{buffer_file_dir}/{oldest_buffer_file}'

    with open(buffer_file_path, 'rb') as f:
        if os.fstat(f.fileno()).st_size > max_bytes:
            os.remove(buffer_file_path)
            raise SoftError('Error: Discarded oversized Qubes buffer file.')
        packet = f.read(max_bytes + 1)

    os.remove(buffer_file_path)

    if len(packet) > max_bytes:
        raise SoftError('Error: Discarded oversized Qubes buffer file.')

    return packet, oldest_buffer_file
