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

from src.database.word_list import eff_wordlist


class TestEffWordList(unittest.TestCase):
    """Verify the entropy and selection guarantees of the bundled list."""

    def test_contains_six_to_the_fifth_words(self) -> None:
        """Provide the documented 7776 equally selectable passphrase words."""
        self.assertEqual(len(eff_wordlist), 6 ** 5)

    def test_contains_no_duplicate_words(self) -> None:
        """Keep every random selection outcome distinct."""
        self.assertEqual(len(set(eff_wordlist)), len(eff_wordlist))
