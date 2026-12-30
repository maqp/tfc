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

from tests.end_to_end.common.statics import User
from tests.end_to_end.security.endpoint_attacks import EndpointAttackTestCase


class TestExcessiveRatchetOffset(EndpointAttackTestCase):
    """Warn when an authenticated contact sends a ratchet offset beyond the limit."""

    def test_show_receiver_warning_for_excessive_hash_ratchet_offset(self) -> None:
        """Send a valid encrypted header with an excessive offset and show the confirmation prompt."""
        self._action(User.Alice, 'excessive_offset')
        result = self._action(User.Bob, 'expect_excessive_offset')
        self.assertIn('4,097 messages have been lost', result['threat'])
        self.assertIn('Do you want to catch up?', result['threat'])
        self.assertIn('denial of service attack', result['threat'])

    def test_sync_the_transmitter_hash_ratchet_limit_to_receiver(self) -> None:
        """Send a changed threshold over the normal encrypted settings channel."""
        self._action(User.Alice, 'change_ratchet_limit')


if __name__ == '__main__':
    unittest.main()
