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

from src.common.types_custom import BoolRequireResends, IntAutoreplayTimes
from src.common.utils.io_replay import should_cache_gateway_packets

_checks = unittest.TestCase()


def test_normal_mode_manual_resends_keep_bounded_packet_cache() -> None:
    """Manual resend buttons need ciphertext even when automatic recovery is off."""
    cache_packet = should_cache_gateway_packets(BoolRequireResends(False),
                                                IntAutoreplayTimes(1),
                                                manual_resends=True)

    _checks.assertIs(cache_packet, True)
