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

from dataclasses import FrozenInstanceError

from src.backend.transmitter.key_exchanges.fingerprint_display import FingerprintDisplay, format_fingerprint
from src.common.crypto.fingerprint import Fingerprint


class TestFingerprintDisplay(unittest.TestCase):
    """Test stable grouping and immutable display values."""

    def test_fingerprint_groups_and_bounds_the_decimal_representation(self) -> None:
        """Group variable-width decimals and cap long values at 75 digits."""
        test_vectors = (
            (bytes(range(32)),
             '17807 31860 62770 00449 60722\n'
             '56837 65922 00742 32963 73031\n'
             '99754 54759 83699 79440 671'),
            (bytes([255]) * 32,
             '11579 20892 37316 19542 35709\n'
             '85008 68790 78532 69984 66564\n'
             '05640 39457 58400 79131 29639'),
        )

        for fingerprint_bytes, expected in test_vectors:
            with self.subTest(fingerprint_bytes=fingerprint_bytes):
                self.assertEqual(format_fingerprint(Fingerprint(fingerprint_bytes)), expected)

    def test_display_retains_both_roles_and_is_immutable(self) -> None:
        """Keep user and contact fingerprints distinct in a frozen value object."""
        display = FingerprintDisplay(user='11111', contact='22222')

        self.assertEqual((display.user, display.contact), ('11111', '22222'))
        with self.assertRaises(FrozenInstanceError):
            setattr(display, 'user', '33333')
