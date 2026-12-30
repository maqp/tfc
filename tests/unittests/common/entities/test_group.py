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

from typing import cast, Optional as O
from unittest.mock import MagicMock

from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.nick import Nick
from src.common.exceptions import ValidationError
from src.common.statics import FileReceptionMode, DummyID, KexStatus
from src.common.types_custom import (
    BoolLogMessages,
    BoolShowMessagePreview,
    BoolShowNotifications,
    IntOrderNo,
    IntOrderNoPinned,
)
from src.common.utils.encoding import bool_to_bytes, int_to_bytes, str_to_padded_bytes


PROFILE_A = OnionServicePrivateKey(b'\x41' * 32)
PROFILE_B = OnionServicePrivateKey(b'\x42' * 32)


def contact(seed: int, profile_key: OnionServicePrivateKey = PROFILE_A) -> Contact:
    """Build a deterministic contact owned by the selected profile."""
    remote = OnionServicePrivateKey(bytes([seed]) * 32)
    return Contact(OnionPublicKeyContact(remote.onion_pub_key.ed_25519_pub_key), Nick(f'Contact {seed}'),
                   FingerprintUser(bytes([seed]) * 32), FingerprintContact(bytes([seed + 1]) * 32),
                   KexStatus.NONE, BoolLogMessages(True), FileReceptionMode.ACCEPT_AUTOMATICALLY, BoolShowNotifications(True),
                   OnionPublicKeyProfile.from_private_key(profile_key))


def group(members         : O[list[Contact]] = None,
          capacity        : int             = 3,
          order_no        : IntOrderNo      = IntOrderNo(0),
          order_no_pinned : IntOrderNoPinned = IntOrderNoPinned(0),
          ) -> tuple[Group, MagicMock]:
    """Build a group and return its persistence callback mock."""
    store_groups = MagicMock()
    settings     = MagicMock(max_number_of_group_members=capacity)
    item = Group(GroupName('Friends'), GroupID(b'\x01\x02\x03\x04'),
                 BoolLogMessages(True), BoolShowNotifications(False), members or [], settings, store_groups,
                 OnionPublicKeyProfile.from_private_key(PROFILE_A), order_no, order_no_pinned)
    return item, store_groups


class TestGroup(unittest.TestCase):
    """Test profile isolation, membership changes, and padded group records."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Identity and Serialization                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_group_exposes_members_and_serializes_to_configured_capacity(self) -> None:
        """Include profile ownership, settings, and dummy members in fixed-size records."""
        member       = contact(0x51)
        item, _      = group([member])
        profile_key  = OnionPublicKeyProfile.from_private_key(PROFILE_A)
        dummy_member = OnionPublicKeyContact.from_onion_address(DummyID.DUMMY_MEMBER, DO_NOT_VALIDATE=True)
        expected     = (profile_key.serialize()
                        + str_to_padded_bytes('Friends')
                        + b'\x01\x02\x03\x04'
                        + bool_to_bytes(True)
                        + bool_to_bytes(False)
                        + bool_to_bytes(False)
                        + bytes(16)
                        + member.onion_pub_key.serialize()
                        + 2 * dummy_member.serialize())

        self.assertEqual(list(item), [member])
        self.assertEqual(len(item), 1)
        self.assertEqual(item.profile_pub_key, profile_key)
        self.assertEqual(item.get_list_of_member_pub_keys(), [member.onion_pub_key])
        self.assertEqual(item.serialize(), expected)
        self.assertEqual(len(expected), 56 + 1024 + 4 + 3 + 16 + 3 * 56)

    def test_preview_serializes_before_positions_without_shifting_members(self) -> None:
        """Store both preview values while preserving group order and member padding."""
        member  = contact(0x51)
        item, _ = group([member], order_no=IntOrderNo(257), order_no_pinned=IntOrderNoPinned(258))
        dummy   = OnionPublicKeyContact.from_onion_address(DummyID.DUMMY_MEMBER, DO_NOT_VALIDATE=True)
        self.assertFalse(item.show_message_preview)
        for enabled, preview_byte in ((True, b'\x01'), (False, b'\x00')):
            with self.subTest(enabled=enabled):
                item.show_message_preview = BoolShowMessagePreview(enabled)
                serialized = item.serialize()
                self.assertEqual(serialized[1084:1087], b'\x01\x00' + preview_byte)
                self.assertEqual(serialized[1087:1103], int_to_bytes(257) + int_to_bytes(258))
                self.assertEqual(serialized[1103:], member.onion_pub_key.serialize() + 2 * dummy.serialize())
                self.assertEqual(len(serialized), 1271)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Membership State Changes                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_add_members_deduplicates_and_persists_only_actual_changes(self) -> None:
        """Add new same-profile members once while preserving existing member order."""
        first, second      = contact(0x51), contact(0x52)
        item, store_groups = group([first])

        item.add_members([first, second])
        self.assertEqual(list(item), [first, second])
        store_groups.assert_called_once_with()

        item.add_members([first, second])
        store_groups.assert_called_once_with()

    def test_remove_members_reports_changes_and_persists_only_when_needed(self) -> None:
        """Remove known keys while leaving unknown keys and empty groups untouched."""
        first, second = contact(0x51), contact(0x52)
        item, store_groups = group([first, second])

        self.assertFalse(item.remove_members([contact(0x53).onion_pub_key]))
        self.assertTrue(item.remove_members([first.onion_pub_key]))
        self.assertEqual(list(item), [second])
        store_groups.assert_called_once_with()
        self.assertTrue(item.has_member(second.onion_pub_key))
        self.assertFalse(item.has_member(first.onion_pub_key))

        self.assertTrue(item.remove_members([second.onion_pub_key]))
        self.assertEqual(list(item), [])
        self.assertEqual(store_groups.call_count, 2)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Invalid Inputs                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_constructor_rejects_invalid_normal_and_pinned_order_numbers(self) -> None:
        """Reject negative, boolean, and non-integer positions in either section."""
        for value in (-1, True, False, 1.5, '1', None):
            for field_name in ('order', 'pinned order'):
                with self.subTest(field=field_name, value=value), \
                        self.assertRaisesRegex(ValidationError,
                                               f'^Group {field_name} must be a non-negative integer\\.$'):
                    if field_name == 'order':
                        group(order_no=cast(IntOrderNo, value))
                    else:
                        group(order_no_pinned=cast(IntOrderNoPinned, value))

    def test_serialization_preserves_independent_normal_and_pinned_order_numbers(self) -> None:
        """Retain both positions between the group settings and member records."""
        item, _ = group(order_no=IntOrderNo(257), order_no_pinned=IntOrderNoPinned(258))
        offset = len(item.profile_pub_key.serialize()) + len(str_to_padded_bytes('Friends')) + 4 + 3

        self.assertEqual(item.order_no, 257)
        self.assertEqual(item.order_no_pinned, 258)
        self.assertEqual(item.serialize()[offset:offset + 16], int_to_bytes(257) + int_to_bytes(258))

    def test_constructor_and_addition_reject_cross_profile_or_excess_members(self) -> None:
        """Prevent cross-profile groups and member counts above configured capacity."""
        with self.assertRaises(ValidationError):
            group([contact(0x51, PROFILE_B)])
        with self.assertRaises(ValidationError):
            group([contact(0x51), contact(0x52)], capacity=1)

        item, store_groups = group(capacity=1)
        with self.assertRaises(ValidationError):
            item.add_members([contact(0x51), contact(0x52)])
        self.assertEqual(list(item), [])
        store_groups.assert_not_called()

    def test_constructor_and_serialization_reject_invalid_profile_or_mutated_capacity(self) -> None:
        """Reject missing ownership and post-construction member-count violations."""
        settings = MagicMock(max_number_of_group_members=1)
        with self.assertRaises(ValidationError):
            Group(GroupName('Friends'), GroupID(b'\x01\x02\x03\x04'),
                  BoolLogMessages(True), BoolShowNotifications(False), [], settings,
                  lambda: None, None)  # type: ignore[arg-type]

        item, _ = group(capacity=1)
        item.members.extend([contact(0x51), contact(0x52)])
        with self.assertRaisesRegex(ValidationError, 'exceeds configured member capacity'):
            item.serialize()
