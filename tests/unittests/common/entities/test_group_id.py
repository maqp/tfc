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

from unittest import mock

from src.common.entities.group_id import GroupID
from src.common.exceptions import CriticalError, ValidationError


GROUP_ID       = b'\x01\x02\x03\x04'
OTHER_GROUP_ID = b'\x05\x06\x07\x08'


class TestGroupID(unittest.TestCase):
    """Test group-ID validation, conversion, and comparison."""

    def test_constructor_round_trips_raw_and_human_readable_bytes(self) -> None:
        """Preserve valid four-byte IDs through Base58 conversion."""
        group_id = GroupID(GROUP_ID)

        self.assertEqual(group_id.raw_bytes, GROUP_ID)
        self.assertEqual(group_id.hr_value, str(group_id))
        self.assertEqual(GroupID.from_string(str(group_id)), group_id)
        self.assertEqual(hash(group_id), hash(GROUP_ID))

    def test_constructor_rejects_group_ids_of_invalid_length(self) -> None:
        """Require exactly the protocol's four group-ID bytes."""
        for value in (b'', GROUP_ID[:-1], GROUP_ID + b'\x00', '1234'):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    GroupID(value)  # type: ignore[arg-type]

    def test_from_string_rejects_malformed_base58_encoding(self) -> None:
        """Reject human-readable IDs with invalid alphabet or checksum data."""
        for value in ('0', str(GroupID(GROUP_ID))[:-1]):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    GroupID.from_string(value)

    def test_equality_and_inequality_compare_only_group_ids(self) -> None:
        """Keep equality and hash collection membership based on raw ID bytes."""
        group_id       = GroupID(GROUP_ID)
        equal_group_id = GroupID(GROUP_ID)
        other_group_id = GroupID(OTHER_GROUP_ID)

        self.assertTrue(group_id == equal_group_id)
        self.assertFalse(group_id == other_group_id)
        self.assertFalse(group_id == GROUP_ID)
        self.assertFalse(group_id != equal_group_id)
        self.assertTrue(group_id != other_group_id)
        self.assertTrue(group_id != GROUP_ID)
        self.assertEqual(len({group_id, equal_group_id, other_group_id}), 2)

    @mock.patch('src.common.exceptions.graceful_exit')
    def test_raw_bytes_fails_closed_if_internal_id_state_is_corrupted(self, mock_exit: mock.MagicMock) -> None:
        """Prevent exporting a group ID after its internal value has been cleared."""
        group_id = GroupID(GROUP_ID)
        group_id._GroupID__group_id = None  # type: ignore[assignment]

        with self.assertRaisesRegex(CriticalError, 'GroupID is not set.'):
            _ = group_id.raw_bytes
        mock_exit.assert_called_once()
