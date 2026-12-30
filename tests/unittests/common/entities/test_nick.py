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

from src.common.entities.nick import Nick
from src.common.utils.encoding import padded_bytes_to_str


class TestNick(unittest.TestCase):
    """Test nickname representation, comparison, and file-name conversion."""

    def test_nick_exposes_printable_padded_and_safe_directory_forms(self) -> None:
        """Preserve display text while replacing path separators for file storage."""
        nick = Nick('Alice/Bob')

        self.assertEqual(str(nick), 'Alice/Bob')
        self.assertEqual(nick.value, 'Alice/Bob')
        self.assertEqual(len(nick.nick_bytes), 1024)
        self.assertEqual(padded_bytes_to_str(nick.nick_bytes), 'Alice/Bob')
        self.assertEqual(nick.sender_dir_name, 'Alice-Bob')

        with self.assertRaises(AttributeError):
            setattr(nick, 'value', 'Charlie')

    def test_dot_directory_names_are_prefixed_with_an_underscore(self) -> None:
        """Keep dot nicknames from selecting the current or parent directory."""
        self.assertEqual(Nick('.').sender_dir_name, '_.')
        self.assertEqual(Nick('..').sender_dir_name, '_..')

    def test_equality_and_inequality_compare_only_nick_wrappers(self) -> None:
        """Keep equality exact for matching, different, and foreign nickname values."""
        nick, equal_nick, other_nick = Nick('Alice'), Nick('Alice'), Nick('Bob')
        self.assertTrue(nick  == equal_nick)
        self.assertFalse(nick == other_nick)
        self.assertFalse(nick == 'Alice')
        self.assertFalse(nick != equal_nick)
        self.assertTrue(nick  != other_nick)
        self.assertTrue(nick  != 'Alice')
