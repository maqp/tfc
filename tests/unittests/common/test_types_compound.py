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

from typing import get_args, get_origin

from src.common.types_compound import CommandPacketQueueData, GroupMgmtMessageTuple, TorDataTuple
from src.common.types_custom import BytesMsgTimestamp

_checks = unittest.TestCase()


def test_queue_payload_aliases_remain_fixed_length_tuples() -> None:
    """Keep queue tuples fixed-size with a typed command creation timestamp."""
    _checks.assertIs(get_origin(CommandPacketQueueData), tuple)
    _checks.assertEqual(len(get_args(CommandPacketQueueData)), 4)
    _checks.assertIs(get_args(CommandPacketQueueData)[3], BytesMsgTimestamp)
    _checks.assertIs(get_origin(GroupMgmtMessageTuple), tuple)
    _checks.assertEqual(len(get_args(GroupMgmtMessageTuple)), 5)
    _checks.assertIs(get_origin(TorDataTuple), tuple)
    _checks.assertEqual(len(get_args(TorDataTuple)), 2)
