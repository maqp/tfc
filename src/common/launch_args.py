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
import dataclasses
import sys

from typing import Optional as O, TYPE_CHECKING

if TYPE_CHECKING:
    from src.common.gateway.local_test import LocalTestDiodeLink

from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolTestRun, IntLocalTestProfile


DEFAULT_LOCAL_TEST_PROFILE = IntLocalTestProfile(1)


@dataclasses.dataclass(frozen=True, slots=True)
class LaunchArgumentsTCB:
    """Transmitter/Receiver Program launch arguments."""
    program_name       : ProgramName
    program_id         : ProgramID
    local_test         : BoolLocalTest
    data_diode_sockets : BoolDataDiodeSockets
    qubes              : BoolQubes
    test_run           : BoolTestRun             = BoolTestRun(False)
    local_test_profile : IntLocalTestProfile     = DEFAULT_LOCAL_TEST_PROFILE
    launch_test        : bool                    = False
    local_test_input   : O['LocalTestDiodeLink'] = None
    local_test_output  : O['LocalTestDiodeLink'] = None


@dataclasses.dataclass(frozen=True, slots=True)
class LaunchArgumentsRelay:
    """Relay Program launch arguments."""
    local_test           : BoolLocalTest
    data_diode_sockets   : BoolDataDiodeSockets
    qubes                : BoolQubes
    test_run             : BoolTestRun
    local_test_profile   : IntLocalTestProfile     = DEFAULT_LOCAL_TEST_PROFILE
    program_id           : ProgramID               = ProgramID.RP
    program_name         : ProgramName             = ProgramName.RELAY
    e2e_test_port_number : O[int]                  = None
    launch_test          : bool                    = False
    local_test_input     : O['LocalTestDiodeLink'] = None
    local_test_output    : O['LocalTestDiodeLink'] = None


@dataclasses.dataclass(frozen=True, slots=True)
class LaunchArgumentsLocalTest:
    """Local-test wrapper launch arguments."""
    local_test_profile   : IntLocalTestProfile  = DEFAULT_LOCAL_TEST_PROFILE
    data_diode_sockets   : BoolDataDiodeSockets = BoolDataDiodeSockets(False)
    local_test_user      : str                  = ''
    e2e_test_port_number : O[int]               = None
    launch_test          : bool                 = False
    separate_windows     : bool                 = False


def parse_local_test_profile(value: str) -> IntLocalTestProfile:
    """Parse a local-testing profile number."""
    try:
        profile = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('profile must be an integer') from exc

    if profile < 1:
        raise argparse.ArgumentTypeError('profile must be at least 1')

    return IntLocalTestProfile(profile)


def add_local_test_profile_argument(parser: argparse.ArgumentParser) -> None:
    """Add the local-testing profile flag to a launch argument parser."""
    parser.add_argument('-p',
                        type    = parse_local_test_profile,
                        default = DEFAULT_LOCAL_TEST_PROFILE,
                        dest    = 'local_test_profile',
                        metavar = 'N',
                        help    = 'use local-testing profile N (1: ~/.tfc, N>1: ~/.tfcN)')


def process_arguments_tcb(program_id: ProgramID) -> LaunchArgumentsTCB:
    """Load TCB launch arguments for the launcher's fixed program identity.

    The arguments are determined by the desktop entries and local-test
    GUI. The descriptions here are provided for completeness.
    """
    program_name = {ProgramID.TX: ProgramName.TRANSMITTER,
                    ProgramID.RX: ProgramName.RECEIVER}[program_id]

    parser = argparse.ArgumentParser(f'python3 {sys.argv[0]}',
                                     usage  = '%(prog)s [OPTION]',
                                     epilog = 'Full documentation at: <https://github.com/maqp/tfc/wiki>')

    parser.add_argument('-l',
                        action  = 'store_true',
                        default = False,
                        dest    = 'local_test',
                        help    = 'enable local testing mode')

    parser.add_argument('-d',
                        action  = 'store_true',
                        default = False,
                        dest    = 'data_diode_sockets',
                        help    = 'use data diode simulator sockets during local testing mode')

    parser.add_argument('-q',
                        action  = 'store_true',
                        default = False,
                        dest    = 'qubes',
                        help    = 'exchange packets via qrexec RPC. Allows running TFC in qubes')

    add_local_test_profile_argument(parser)
    parser.add_argument('--launch-test', action='store_true', help='show the login window, then exit without logging in')

    args = parser.parse_args()

    return LaunchArgumentsTCB(program_name       = program_name,
                              program_id         = program_id,
                              local_test         = BoolLocalTest       (True) if args.local_test         else BoolLocalTest       (False),
                              data_diode_sockets = BoolDataDiodeSockets(True) if args.data_diode_sockets else BoolDataDiodeSockets(False),
                              qubes              = BoolQubes           (True) if args.qubes              else BoolQubes           (False),
                              local_test_profile = args.local_test_profile,
                              launch_test        = args.launch_test)


def process_arguments_relay() -> LaunchArgumentsRelay:
    """Load program-specific settings from command line arguments.

    The arguments are determined by the desktop entries and local-test
    GUI. The descriptions here are provided for completeness.
    """
    parser = argparse.ArgumentParser(f'python3 {sys.argv[0]}',
                                     usage  = '%(prog)s [OPTION]',
                                     epilog = 'Full documentation at: <https://github.com/maqp/tfc/wiki>')

    parser.add_argument('-l',
                        action  = 'store_true',
                        default = False,
                        dest    = 'local_test',
                        help    = 'enable local testing mode')

    parser.add_argument('-d',
                        action  = 'store_true',
                        default = False,
                        dest    = 'data_diode_sockets',
                        help    = 'use data diode simulator sockets during local testing mode')

    parser.add_argument('-q',
                        action  = 'store_true',
                        default = False,
                        dest    = 'qubes',
                        help    = 'exchange packets via qrexec RPC. Allows running TFC in qubes')

    parser.add_argument('-t',
                        action  = 'store_true',
                        default = False,
                        dest    = 'test_run',
                        help    = 'publish two test profiles that send each other a contact request')

    add_local_test_profile_argument(parser)
    parser.add_argument('--launch-test', action='store_true', help='show the window, then exit without starting Tor')

    args = parser.parse_args()

    return LaunchArgumentsRelay(local_test         = BoolLocalTest       (True) if args.local_test         else BoolLocalTest       (False),
                                data_diode_sockets = BoolDataDiodeSockets(True) if args.data_diode_sockets else BoolDataDiodeSockets(False),
                                qubes              = BoolQubes           (True) if args.qubes              else BoolQubes           (False),
                                test_run           = BoolTestRun         (True) if args.test_run           else BoolTestRun         (False),
                                local_test_profile = args.local_test_profile,
                                launch_test        = args.launch_test)


def process_arguments_local_test() -> LaunchArgumentsLocalTest:
    """Load local-test launch settings from command line arguments."""
    parser = argparse.ArgumentParser(f'python3 {sys.argv[0]}',
                                     usage  = '%(prog)s [OPTION]',
                                     epilog = 'Full documentation at: <https://github.com/maqp/tfc/wiki>')

    add_local_test_profile_argument(parser)
    parser.add_argument('--launch-test', action='store_true', help='show all program panes, then exit without logging in')
    parser.add_argument('-d',
                        action  = 'store_true',
                        default = False,
                        dest    = 'data_diode_sockets',
                        help    = 'run local testing through GUI data diode simulators')
    parser.add_argument('--user',
                        default = '',
                        dest    = 'local_test_user',
                        metavar = 'NAME',
                        help    = 'show NAME in the local-testing window title')
    parser.add_argument('--separate-windows',
                        action = 'store_true',
                        help   = 'show each program in its own window with its normal title')
    args = parser.parse_args()

    return LaunchArgumentsLocalTest(local_test_profile = args.local_test_profile,
                                    data_diode_sockets = BoolDataDiodeSockets(True) if args.data_diode_sockets else BoolDataDiodeSockets(False),
                                    local_test_user    = args.local_test_user.strip(),
                                    launch_test        = args.launch_test,
                                    separate_windows   = args.separate_windows)
