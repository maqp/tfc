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

import errno
import fcntl
import os
import socket
import tempfile

from collections.abc import Iterator
from contextlib import contextmanager, ExitStack
from pathlib import Path

from src.common.statics import NetworkLiterals, PortNumber, SocketNumber
from src.common.types_custom import IntPortNumberFlask


@contextmanager
def reserve_local_test_profiles(count: int) -> Iterator[tuple[int, ...]]:
    """Lease free profile port groups outside Linux's ephemeral TCP range."""
    ephemeral_start, ephemeral_end = map(
        int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    lock_directory = Path(tempfile.gettempdir()) / f'tfc-e2e-profiles-{os.getuid()}'
    lock_directory.mkdir(exist_ok=True)

    profiles: list[int] = []
    with ExitStack() as leases:
        # Keep this test namespace separate from the GUI's usual low profiles
        # and the older fixed E2E profiles, whose ports start around 45000.
        for profile in range(1001, 2001):
            ports = [int(base) + (profile - 1) * 10 for base in (PortNumber.FLASK_PORT, *SocketNumber)]
            if any(ephemeral_start <= port <= ephemeral_end for port in ports):
                continue

            lease = (lock_directory / f'{profile}.lock').open('a+b')
            try:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                for port in ports:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind((NetworkLiterals.LOCALHOST_IP, port))
            except BlockingIOError:
                lease.close()
                continue
            except OSError as error:
                lease.close()
                if error.errno == errno.EADDRINUSE:
                    continue
                raise

            leases.enter_context(lease)
            profiles.append(profile)
            if len(profiles) == count:
                break
        else:
            raise RuntimeError(f'Could not reserve {count} free local-test profiles')

        # The parent keeps the leases until its worker groups have been reaped.
        yield tuple(profiles)


def lease_local_flask_port(leases: ExitStack) -> IntPortNumberFlask:
    """Keep a Flask port outside the ephemeral range reserved until worker exit."""
    profile, = leases.enter_context(reserve_local_test_profiles(1))
    return IntPortNumberFlask(PortNumber.FLASK_PORT + (profile - 1) * 10)
