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

from src.common.utils.conversion import human_readable_size, round_up


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Display File Size                             │
# └───────────────────────────────────────────────────────────────────────────┘

class TestHumanReadableSize(unittest.TestCase):
    """Test unit selection and fixed decimal formatting."""

    def test_sizes_select_the_expected_unit_at_each_boundary(self) -> None:
        """Keep byte units stable immediately before and at every power of 1024."""
        cases = tuple((1024 ** exponent, f'1.0{unit}B')
                      for exponent, unit in enumerate(('', 'Ki', 'Mi', 'Gi', 'Ti', 'Pi', 'Ei', 'Zi', 'Yi')))
        cases += ((0, '0.0B'), (1023, '1023.0B'))

        for size, expected in cases:
            with self.subTest(size=size):
                self.assertEqual(human_readable_size(size), expected)

    def test_negative_sizes_use_their_absolute_magnitude_for_unit_selection(self) -> None:
        """Format negative values symmetrically with ordinary byte sizes."""
        self.assertEqual(human_readable_size(-1024), '-1.0KiB')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Rounding                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TestRoundUp(unittest.TestCase):
    """Test ceiling rounding to ten-byte boundaries."""

    def test_rounds_integer_and_float_values_toward_positive_infinity(self) -> None:
        """Preserve exact multiples while advancing fractional and nearby values."""
        for value, expected in ((0, 0), (10, 10), (11, 20), (-11, -10), (10.01, 20)):
            with self.subTest(value=value):
                self.assertEqual(round_up(value), expected)
