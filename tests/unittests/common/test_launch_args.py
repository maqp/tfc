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
import sys
import unittest

from unittest.mock import patch

from src.common.launch_args import (
    add_local_test_profile_argument,
    DEFAULT_LOCAL_TEST_PROFILE,
    LaunchArgumentsLocalTest,
    LaunchArgumentsRelay,
    LaunchArgumentsTCB,
    parse_local_test_profile,
    process_arguments_local_test,
    process_arguments_relay,
    process_arguments_tcb,
)
from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolTestRun, IntLocalTestProfile


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Profile Parsing                              │
# └───────────────────────────────────────────────────────────────────────────┘

class TestLocalTestProfileArgument(unittest.TestCase):
    """Test shared local-testing profile argument behavior."""

    def test_profile_parser_accepts_positive_integers(self) -> None:
        """Convert positive command-line values to their typed profile number."""
        self.assertEqual(parse_local_test_profile('7'), IntLocalTestProfile(7))

    def test_profile_parser_rejects_non_positive_or_non_numeric_values(self) -> None:
        """Reject invalid local-testing profile values at the CLI boundary."""
        for value, message in (('0', 'at least 1'), ('-2', 'at least 1'), ('Alice', 'must be an integer')):
            with self.subTest(value=value):
                with self.assertRaisesRegex(argparse.ArgumentTypeError, message):
                    parse_local_test_profile(value)

    def test_argument_registration_uses_the_documented_default_and_destination(self) -> None:
        """Expose one reusable profile option on parsers that need it."""
        parser = argparse.ArgumentParser()
        add_local_test_profile_argument(parser)

        self.assertEqual(parser.parse_args([]).local_test_profile, DEFAULT_LOCAL_TEST_PROFILE)
        self.assertEqual(parser.parse_args(['-p', '3']).local_test_profile, IntLocalTestProfile(3))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               TCB Arguments                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestTCBArguments(unittest.TestCase):
    """Test Transmitter and Receiver command-line parsing."""

    @patch.object(sys, 'argv', ['tfc.py'])
    def test_defaults_launch_the_transmitter(self) -> None:
        """Select Transmitter and disabled optional transports by default."""
        arguments = process_arguments_tcb(ProgramID.TX)

        self.assertEqual(arguments, LaunchArgumentsTCB(ProgramName.TRANSMITTER,
                                                        ProgramID.TX,
                                                        BoolLocalTest(False),
                                                        BoolDataDiodeSockets(False),
                                                        BoolQubes(False)))

    @patch.object(sys, 'argv', ['tfc-receiver.py', '-l', '-d', '-q', '-p', '4'])
    def test_receiver_launcher_preserves_enabled_optional_transports(self) -> None:
        """Preserve every supplied flag with the launcher's Receiver identity."""
        arguments = process_arguments_tcb(ProgramID.RX)

        self.assertEqual(arguments, LaunchArgumentsTCB(ProgramName.RECEIVER,
                                                        ProgramID.RX,
                                                        BoolLocalTest(True),
                                                        BoolDataDiodeSockets(True),
                                                        BoolQubes(True),
                                                        local_test_profile=IntLocalTestProfile(4)))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Relay Arguments                              │
# └───────────────────────────────────────────────────────────────────────────┘

class TestRelayArguments(unittest.TestCase):
    """Test Relay command-line parsing."""

    @patch.object(sys, 'argv', ['relay.py'])
    def test_defaults_keep_every_optional_relay_mode_disabled(self) -> None:
        """Supply the Relay's fixed identity and disabled optional modes."""
        self.assertEqual(process_arguments_relay(), LaunchArgumentsRelay(BoolLocalTest(False),
                                                                          BoolDataDiodeSockets(False),
                                                                          BoolQubes(False),
                                                                          BoolTestRun(False)))

    @patch.object(sys, 'argv', ['relay.py', '-l', '-d', '-q', '-t', '-p', '2'])
    def test_flags_enable_relay_modes_and_choose_profile(self) -> None:
        """Convert every Relay flag to its typed launch argument."""
        arguments = process_arguments_relay()

        self.assertEqual(arguments, LaunchArgumentsRelay(BoolLocalTest(True),
                                                          BoolDataDiodeSockets(True),
                                                          BoolQubes(True),
                                                          BoolTestRun(True),
                                                          local_test_profile=IntLocalTestProfile(2)))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Local-Test Arguments                            │
# └───────────────────────────────────────────────────────────────────────────┘

class TestLocalTestArguments(unittest.TestCase):
    """Test local-test wrapper parsing."""

    @patch.object(sys, 'argv', ['local_test.py'])
    def test_defaults_keep_local_test_options_empty(self) -> None:
        """Use the first profile and no optional title or diode mode."""
        self.assertEqual(process_arguments_local_test(), LaunchArgumentsLocalTest())

    @patch.object(sys, 'argv', ['local_test.py', '-p', '5', '-d', '--user', '  Alice  '])
    def test_flags_preserve_profile_diode_mode_and_trim_user_name(self) -> None:
        """Trim the display name and preserve selected local-test options."""
        self.assertEqual(process_arguments_local_test(), LaunchArgumentsLocalTest(IntLocalTestProfile(5),
                                                                                   BoolDataDiodeSockets(True),
                                                                                   'Alice'))
