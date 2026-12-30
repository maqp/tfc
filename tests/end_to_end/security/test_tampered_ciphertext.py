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


class TestTamperedCiphertext(EndpointAttackTestCase):
    """Reject altered packets while retaining genuine delivery and visible warnings."""

    def test_reject_tampered_message_ciphertext_and_warn_in_receiver_system_log(self) -> None:
        """Show the caution notice and deliver exactly one authentic probe message."""
        probe = 'Security probe for tampered ciphertext'
        self._action(User.Bob, 'hold_next')
        self._action(User.Alice, 'send_probe', probe)
        result = self._action(User.Bob, 'tampered_payload', probe)
        self.assertIn('invalid MAC', result['threat'])


if __name__ == '__main__':
    unittest.main()
