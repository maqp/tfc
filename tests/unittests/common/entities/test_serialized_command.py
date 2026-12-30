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

import unittest

from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import ValidationError
from src.common.statics import RxCommand


class TestSerializedCommand(unittest.TestCase):
    """Test serialized command construction and opaque byte comparison."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Construction                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_constructor_joins_valid_header_and_optional_payload(self) -> None:
        """Expose the precise wire representation with and without payload bytes."""
        header_only = SerializedCommand(RxCommand.CLEAR_SCREEN)
        command     = SerializedCommand(RxCommand.CH_NICKNAME, b'Alice')

        self.assertEqual(header_only.command_bytes, b'')
        self.assertEqual(header_only.raw_bytes,     bytes(RxCommand.CLEAR_SCREEN))
        self.assertEqual(command.command_bytes,     b'Alice')
        self.assertEqual(command.raw_bytes,         bytes(RxCommand.CH_NICKNAME) + b'Alice')
        with self.assertRaises(AttributeError):
            setattr(command, 'command_bytes', b'Bob')

    def test_constructor_rejects_a_non_command_header(self) -> None:
        """Require an enum value from the Receiver command protocol."""
        with self.assertRaises(ValidationError) as context:
            SerializedCommand(b'CS')  # type: ignore[arg-type]
        self.assertEqual(str(context.exception),
                         "Expected <class 'RxCommand'>, but type of 'header' was <class 'bytes'>")

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Comparison                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_equality_and_inequality_compare_complete_serialized_bytes(self) -> None:
        """Distinguish headers, payloads, and foreign objects precisely."""
        command       = SerializedCommand(RxCommand.CH_NICKNAME, b'Alice')
        equal_command = SerializedCommand(RxCommand.CH_NICKNAME, b'Alice')
        other_command = SerializedCommand(RxCommand.CH_NICKNAME, b'Bob')
        other_header  = SerializedCommand(RxCommand.CH_SETTING,  b'Alice')

        self.assertTrue(command == equal_command)
        self.assertFalse(command == other_command)
        self.assertFalse(command == other_header)
        self.assertFalse(command == command.raw_bytes)
        self.assertFalse(command != equal_command)
        self.assertTrue(command != other_command)
        self.assertTrue(command != command.raw_bytes)
