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

from src.common.types_custom import BoolTrafficMasking, BytesWindowUID, IntPortNumberTor, StrURLToken

_checks = unittest.TestCase()


def test_nominal_wrappers_keep_wire_values_unchanged() -> None:
    window_uid = b'window-id'

    _checks.assertIs(BoolTrafficMasking(True), True)
    _checks.assertIs(BytesWindowUID(window_uid), window_uid)
    _checks.assertEqual(IntPortNumberTor(9050), 9050)
    _checks.assertEqual(StrURLToken('token'), 'token')


def test_nominal_wrappers_retain_distinct_underlying_types() -> None:
    _checks.assertIs(getattr(BoolTrafficMasking, '__supertype__'), bool)
    _checks.assertIs(getattr(BytesWindowUID, '__supertype__'), bytes)
    _checks.assertIs(getattr(IntPortNumberTor, '__supertype__'), int)
    _checks.assertIs(getattr(StrURLToken, '__supertype__'), str)
