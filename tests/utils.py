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

import base64
import hashlib
import io
import os
import shutil
import unittest

from contextlib import redirect_stdout
from typing import Any, Callable

from src.common.exceptions import SoftError
from src.common.statics import FieldLength, OnionLiterals
from tests.factories import nick_to_key


def pub_key_to_onion_address(public_key: bytes) -> str:
    """Decode public key byte string to TFC account.

    This decoding is exactly the same process as conversion of Ed25519
    public key of v3 Onion Service into service ID:
        https://github.com/torproject/torspec/blob/main/rend-spec-v3.txt#L2259
    """
    checksum = hashlib.sha3_256(OnionLiterals.ONION_ADDRESS_CHECKSUM_ID
                                + public_key
                                + OnionLiterals.ONION_SERVICE_VERSION
                                ).digest()[:FieldLength.ONION_ADDRESS_CHECKSUM]

    return base64.b32encode(public_key + checksum + OnionLiterals.ONION_SERVICE_VERSION).lower().decode()


def nick_to_onion_address(nick: str) -> str:
    """Produce deterministic v3 Onion Service address from nick."""
    return pub_key_to_onion_address(nick_to_key(nick))


def group_name_to_group_id(name: str) -> bytes:
    """Produce deterministic group ID from group name."""
    return hashlib.sha256(name.encode()).digest()[:FieldLength.GROUP_ID]


class TFCTestCase(unittest.TestCase):

    def assert_se(self,
                  msg      : str,
                  func     : Callable[..., Any],
                  *args    : Any,
                  **kwargs : Any
                  ) -> None:
        """\
        Check that SoftError error is raised
        and that a specific message is displayed.
        """
        e_raised = False
        try:
            func(*args, **kwargs)
        except SoftError as inst:
            e_raised = True
            self.assertEqual(msg, inst.message)

        self.assertTrue(e_raised)

    def assert_prints(self,
                      msg      : str,
                      func     : Callable[..., Any],
                      *args    : Any,
                      **kwargs : Any
                      ) -> None:
        """Check that specific message is printed by function."""
        f = io.StringIO()
        with redirect_stdout(f):
            self.assertIsNone(func(*args, **kwargs))
        self.assertEqual(f.getvalue(), msg)


def cd_unit_test() -> str:
    """Create a directory for the unit test and change to it.

    Separate working directory for unit test protects existing user data
    and allows running tests in parallel.
    """
    name = f"unit_test_{(os.urandom(16)).hex()}/"
    try:
        os.mkdir(name)
    except FileExistsError:
        pass
    os.chdir(name)
    return name


def cleanup(name) -> None:
    """Remove unit test related directory."""
    os.chdir('..')
    shutil.rmtree(f'{name}/')
