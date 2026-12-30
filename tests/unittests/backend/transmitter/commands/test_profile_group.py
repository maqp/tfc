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

from typing import Any

from src.backend.transmitter.commands.profile_group import (
    serialize_group_add_payload,
    serialize_group_create_payload,
    serialize_group_identity_payload,
    serialize_group_remove_payload,
    serialize_group_rename_payload,
)
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.exceptions import ValidationError
from src.common.statics import CryptoVarLength, Separator
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

PROFILE = nick_to_profile_pub_key('Work')
GROUP   = GroupID(b'\x01\x02\x03\x04')
ALICE   = nick_to_contact_pub_key('Alice')
BOB     = nick_to_contact_pub_key('Bob')

IDENTITY = PROFILE.public_bytes_raw + GROUP.raw_bytes


def unchecked(value: object) -> Any:
    """Return a deliberately invalid boundary value without static narrowing."""
    return value


class SeparatorString(str):
    """Reach separator validation independently of ordinary printability."""

    def isprintable(self) -> bool:
        """Report the text as printable so the separator check runs."""
        return True


class TestProfileGroupSerialization(unittest.TestCase):
    """Test exact group command layouts and boundary validation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Serialization                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_identity_create_and_rename_have_exact_layouts(self) -> None:
        """Preserve identity, name separator, and member ordering."""
        name = GroupName('Cypherpunks')

        self.assertEqual(serialize_group_identity_payload(PROFILE, GROUP), IDENTITY)
        self.assertEqual(serialize_group_create_payload(PROFILE, GROUP, name, (ALICE, BOB)),
                         IDENTITY
                         + b'Cypherpunks'
                         + bytes(Separator.US_BYTE)
                         + ALICE.serialize()
                         + BOB.serialize())
        self.assertEqual(serialize_group_rename_payload(PROFILE, GROUP, name),
                         IDENTITY + b'Cypherpunks')

    def test_add_and_remove_share_the_ordered_member_layout(self) -> None:
        """Serialize additions and removals with the same checked identity list."""
        expected = IDENTITY + ALICE.serialize() + BOB.serialize()

        self.assertEqual(serialize_group_add_payload(PROFILE, GROUP, (ALICE, BOB)), expected)
        self.assertEqual(serialize_group_remove_payload(PROFILE, GROUP, (ALICE, BOB)), expected)
        self.assertEqual(serialize_group_add_payload(PROFILE, GROUP, ()), IDENTITY)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Invalid Inputs                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_identity_rejects_wrong_profile_and_group_types(self) -> None:
        """Require typed profile and group identities at the command boundary."""
        cases = ((ALICE, GROUP, 'requires an OnionPublicKeyProfile'),
                 (PROFILE, GROUP.raw_bytes, 'requires a GroupID'))

        for profile, group_id, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    serialize_group_identity_payload(unchecked(profile), unchecked(group_id))

    def test_name_rejects_wrong_type_and_invalid_text(self) -> None:
        """Require a non-empty printable GroupName below the command-field limit."""
        invalid_names = (unchecked('Cypherpunks'),
                         GroupName(unchecked(1)),
                         GroupName(''),
                         GroupName('a' * CryptoVarLength.PADDING),
                         GroupName('Cypherpunks\n'))

        for name in invalid_names:
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValidationError, 'Group command'):
                    serialize_group_rename_payload(PROFILE, GROUP, name)

    def test_name_rejects_the_wire_field_separator(self) -> None:
        """Prevent a validated name from changing the create-command field layout."""
        separator = bytes(Separator.US_BYTE).decode()
        name      = GroupName(SeparatorString(f'Cypher{separator}punks'))

        with self.assertRaisesRegex(ValidationError, 'contained the field separator'):
            serialize_group_create_payload(PROFILE, GROUP, name, ())

    def test_members_reject_non_sequences_invalid_roles_and_duplicates(self) -> None:
        """Accept only a sequence of unique contact public keys."""
        invalid_members = (unchecked({ALICE}),
                           unchecked(ALICE.serialize()),
                           unchecked('Alice'),
                           unchecked((PROFILE,)),
                           (ALICE, ALICE))
        messages = ('must be a sequence',
                    'must be a sequence',
                    'must be a sequence',
                    'invalid member identity',
                    'duplicate member identities')

        for members, message in zip(invalid_members, messages):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    serialize_group_add_payload(PROFILE, GROUP, members)
