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

from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.common.statics import PublicKeyEncoding


class TestMLKEM1024X448PublicKeyDisplay(unittest.TestCase):
    """Test defaults, explicit contact material, and immutability."""

    def test_defaults_describe_initial_user_public_key_display(self) -> None:
        """Default to a complete Base32 user-key display without contact material."""
        display = MLKEM1024X448PublicKeyDisplay(contact_nick    = 'Alice',
                                                user_address    = 'user.onion',
                                                contact_address = 'alice.onion',
                                                key             = 'USER KEY')

        self.assertEqual(display.contact_nick, 'Alice')
        self.assertEqual(display.user_address, 'user.onion')
        self.assertEqual(display.contact_address, 'alice.onion')
        self.assertEqual(display.key, 'USER KEY')
        self.assertEqual(display.contact_public_key, '')
        self.assertEqual(display.contact_public_key_encoding, PublicKeyEncoding.BASE32)
        self.assertFalse(display.contact_public_key_is_partial)

    def test_explicit_contact_key_state_is_retained_and_immutable(self) -> None:
        """Expose the selected encoding and partial-input state as a frozen value."""
        display = MLKEM1024X448PublicKeyDisplay(contact_nick                  = 'Alice',
                                                user_address                  = 'user.onion',
                                                contact_address               = 'alice.onion',
                                                key                           = 'USER KEY',
                                                contact_public_key            = 'CONTACT KEY',
                                                contact_public_key_encoding   = PublicKeyEncoding.BASE58,
                                                contact_public_key_is_partial = True)

        self.assertEqual(display.contact_public_key, 'CONTACT KEY')
        self.assertEqual(display.contact_public_key_encoding, PublicKeyEncoding.BASE58)
        self.assertTrue(display.contact_public_key_is_partial)
        with self.assertRaises(FrozenInstanceError):
            setattr(display, 'key', 'REPLACEMENT')
