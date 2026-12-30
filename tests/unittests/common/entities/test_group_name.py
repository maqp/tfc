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

from src.common.entities.group_name import GroupName


class TestGroupName(unittest.TestCase):
    """Test group-name representation and comparison."""

    def test_constructor_exposes_the_exact_group_name(self) -> None:
        """Provide both printable and value access to the supplied group name."""
        group_name = GroupName('Friends')

        self.assertEqual(str(group_name), 'Friends')
        self.assertEqual(group_name.value, 'Friends')
        with self.assertRaises(AttributeError):
            setattr(group_name, 'value', 'Family')

    def test_equality_and_inequality_compare_only_group_names(self) -> None:
        """Treat equal wrappers alike while rejecting other names and raw strings."""
        group_name       = GroupName('Friends')
        equal_group_name = GroupName('Friends')
        other_group_name = GroupName('Family')

        self.assertTrue(group_name == equal_group_name)
        self.assertFalse(group_name == other_group_name)
        self.assertFalse(group_name == 'Friends')
        self.assertFalse(group_name != equal_group_name)
        self.assertTrue(group_name != other_group_name)
        self.assertTrue(group_name != 'Friends')
