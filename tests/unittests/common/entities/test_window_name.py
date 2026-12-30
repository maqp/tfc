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

from src.common.entities.window_name import WindowName


class TestWindowName(unittest.TestCase):
    """Test how window names are represented and compared."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Representation                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_constructor_exposes_the_exact_window_name(self) -> None:
        """Preserve the supplied display name for both string and value access."""
        window_name = WindowName('Alice')

        self.assertEqual(str(window_name), 'Alice')
        self.assertEqual(window_name.value, 'Alice')
        with self.assertRaises(AttributeError):
            setattr(window_name, 'value', 'Bob')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Comparison                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_equality_and_inequality_compare_only_window_names(self) -> None:
        """Treat equal wrappers alike while rejecting distinct and foreign values."""
        window_name       = WindowName('Alice')
        equal_window_name = WindowName('Alice')
        other_window_name = WindowName('Bob')

        self.assertTrue(window_name == equal_window_name)
        self.assertFalse(window_name == other_window_name)
        self.assertFalse(window_name == 'Alice')
        self.assertFalse(window_name != equal_window_name)
        self.assertTrue(window_name != other_window_name)
        self.assertTrue(window_name != 'Alice')
