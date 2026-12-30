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

import argparse
import fcntl
import json
import os
import shutil
import tempfile
import unittest

from pathlib import Path
from typing import Optional as O

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.statics import (
    LOGIN_DATABASE_MARKER,
    CompoundFieldLength,
    CryptoVarLength,
    DataDir,
    DBName,
    FieldLength,
    ProgramID,
)
from src.common.utils.encoding import bytes_to_int
from src.common.utils.io import read_bounded_file
from src.common.utils.strings import separate_headers, separate_trailer
from tests.end_to_end.common.argon2 import TEST_ARGON2_MEMORY_LIMIT
from tests.end_to_end.common.blocking_checks import relay_buffer_files, wait_for_relay_buffers
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


USERS         = (User.Alice, User.Bob, User.Chuck, User.David)
DEFAULT_SETUP = Path(__file__).resolve().parents[3] / '.e2e-users'
EXCHANGES     = ((User.Alice, User.Bob,   'hybrid'),
                 (User.Alice, User.Chuck, 'file'),
                 (User.Alice, User.David, 'paper'),
                 (User.Bob,   User.Chuck, 'hybrid'),
                 (User.Bob,   User.David, 'hybrid'),
                 (User.Chuck, User.David, 'hybrid'))

# Bump the fixture version when persisted application data becomes incompatible.
PREPARED_USERS_VERSION = 1
PREPARED_USERS_RECORD  = {'version': PREPARED_USERS_VERSION,
                          'users': list(USERS),
                          'exchanges': [list(exchange) for exchange in EXCHANGES]}


def prepare_test_users(destination: Path = DEFAULT_SETUP, *, if_missing: bool = False) -> None:
    """Build the saved users once when concurrent runs share a destination."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    # The parent exists before the cache and provides a stable lock during publication.
    parent_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(parent_fd, fcntl.LOCK_EX)
        if destination.exists():
            if if_missing:
                return
            raise FileExistsError(f'E2E users already exist at {destination}; choose a new output directory to rebuild.')
        _build_test_users(destination)
    finally:
        os.close(parent_fd)


def saved_logins_fit_argon2_limit(setup: Path) -> bool:
    """Read the cost of each prepared login without deriving its master key."""
    record_size = len(LOGIN_DATABASE_MARKER) + CompoundFieldLength.MASTERKEY_DB_SIZE
    stored_size = record_size + CryptoVarLength.BLAKE2_DIGEST
    cost_width  = FieldLength.ENCODED_INTEGER
    for side in USERS:
        for program in (ProgramID.TX, ProgramID.RX):
            path   = setup / side / DataDir.USER_DATA / f'{program}_{DBName.LOGIN_DATA}'
            stored = read_bounded_file(path, stored_size)
            record, checksum = separate_trailer(stored, CryptoVarLength.BLAKE2_DIGEST)
            if len(record) != record_size or not record.startswith(LOGIN_DATABASE_MARKER) or blake2b(record) != checksum:
                raise ValueError(f'Invalid prepared login record at {path}')

            # The login record ends with the time cost, memory cost, and parallelism.
            _, costs = separate_trailer(record, 3 * cost_width)
            _, memory_cost, _ = separate_headers(costs, [cost_width, cost_width])
            if bytes_to_int(memory_cost) > TEST_ARGON2_MEMORY_LIMIT:
                return False
    return True


def has_pending_deliveries(setup: Path) -> bool:
    """Check whether restoring the saved users would resume queued deliveries."""
    for side in USERS:
        messages, files = relay_buffer_files(setup / side)
        if messages or files:
            return True
    return False


def prepared_test_users(setup: O[Path] = None) -> Path:
    """Return a compatible cache with affordable logins and acknowledged deliveries."""
    if setup is None:
        setup = Path(os.environ.get('TFC_E2E_USERS_DIR', str(DEFAULT_SETUP)))
    if not setup.exists():
        prepare_test_users(setup, if_missing=True)
    if not setup.is_dir():
        raise NotADirectoryError(f'E2E users path is not a directory: {setup}')

    record = json.loads((setup / 'setup.json').read_text(encoding='utf-8'))
    if record.get('version') != PREPARED_USERS_VERSION:
        setup /= f'format-{PREPARED_USERS_VERSION}'
        prepare_test_users(setup, if_missing=True)

    # Keep the older accounts intact because their keys depend on their original costs.
    if not saved_logins_fit_argon2_limit(setup):
        setup /= 'low-argon2'
        prepare_test_users(setup, if_missing=True)
        if not saved_logins_fit_argon2_limit(setup):
            raise ValueError(f'Prepared E2E logins exceed the Argon2 memory limit at {setup}')

    if has_pending_deliveries(setup):
        setup /= 'acknowledged'
        prepare_test_users(setup, if_missing=True)
        if has_pending_deliveries(setup) or not saved_logins_fit_argon2_limit(setup):
            raise ValueError(f'Prepared E2E users still have queued deliveries or expensive logins at {setup}')
    return setup


def _build_test_users(destination: Path) -> None:
    """Perform the six GUI exchanges and save all four cleanly stopped installations."""
    print(f'Preparing reusable E2E users at {destination}', flush=True)
    with tempfile.TemporaryDirectory(prefix='.e2e-users-', dir=destination.parent) as directory:
        saved = Path(directory) / 'users'
        saved.mkdir()
        with FunctionalitySession(USERS, group=True, settings=True, build_users=True) as session:
            for first, second, method in EXCHANGES[1:]:
                print(f'Preparing {first} / {second}: {method}', flush=True)
                for side in (first, second):
                    for kind in ('psk', 'psk_complete'):
                        (session.shared / f'{side}.{kind}.json').unlink(missing_ok=True)
                action = 'add_peer_contact' if method == 'hybrid' else 'add_peer_psk'

                first_id  = session.send(first, action, which=second, method='' if method == 'hybrid' else method)
                second_id = session.send(second, action, which=first, method='' if method == 'hybrid' else method)
                session.wait_result(first, first_id)
                session.wait_result(second, second_id)

            for first, second, _method in EXCHANGES:
                for sender, recipient in ((first, second), (second, first)):
                    text = f'Prepared E2E users: {sender} to {recipient}'
                    for side, peer in ((sender, recipient), (recipient, sender)):
                        command = session.send(side, 'select_group_contact', which=peer)
                        session.wait_result(side, command)
                    command = session.send(sender, 'send_message', text=text)
                    session.wait_result(sender, command)
                    command = session.send(recipient, 'check_message', text=text, direction=MsgDir.Incoming)
                    session.wait_result(recipient, command)

            # Every Receiver has its greetings, but Relay may still be waiting for acknowledgement.
            for side in USERS:
                wait_for_relay_buffers(session, side, pending=False)

            session.close(check_exit=True)
            handoff = saved / 'handoff'
            handoff.mkdir()
            for side in USERS:
                shutil.copytree(session.working_dirs[side], saved / side)
                for kind in ('address', 'local_key_digest'):
                    shutil.copy2(session.shared / f'{side}.{kind}.json', handoff)
            (saved / 'setup.json').write_text(json.dumps(PREPARED_USERS_RECORD), encoding='utf-8')
        saved.rename(destination)
    print(f'Saved reusable E2E users to {destination}', flush=True)


def load_test_users(test_case : unittest.TestCase,
                    *,
                    sides     : tuple[User, ...] = USERS,
                    setup     : O[Path]          = None,
                    wipe      : bool             = False,
                    ) -> FunctionalitySession:
    """Enter an isolated copy of the low-cost cache and register test cleanup."""
    if any(side not in USERS for side in sides):
        raise ValueError('Prepared users are Alice, Bob, Chuck, and David.')
    setup = prepared_test_users(setup)
    record = json.loads((setup / 'setup.json').read_text(encoding='utf-8'))
    if record != PREPARED_USERS_RECORD:
        raise ValueError(f'Saved E2E users at {setup} do not match the required format and exchanges.')
    return test_case.enterContext(FunctionalitySession(sides, group=True, settings=True, prepared_users=setup, wipe=wipe))


def main() -> None:
    """Build reusable users explicitly at the selected destination."""
    parser = argparse.ArgumentParser(description='Prepare Alice, Bob, Chuck, and David once for local E2E categories.')
    parser.add_argument('--output', type=Path, default=DEFAULT_SETUP)
    arguments = parser.parse_args()
    prepare_test_users(arguments.output.resolve())


if __name__ == '__main__':
    main()
