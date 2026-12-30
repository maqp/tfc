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

from src.backend.receiver.commands.profile_group import (
    parse_group_add_payload,
    parse_group_create_payload,
    parse_group_identity_payload,
    parse_group_remove_payload,
    parse_group_rename_payload,
    ParsedGroupCreatePayload,
    ParsedGroupMembersPayload,
    ParsedGroupRenamePayload,
    PROFILE_GROUP_PREFIX_LENGTH,
)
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


PROFILE = nick_to_profile_pub_key('Work')
GROUP   = GroupID(b'G' * 4)
ALICE   = nick_to_contact_pub_key('Alice')
BOB     = nick_to_contact_pub_key('Bob')


class TestProfileGroupIdentity(unittest.TestCase):
    """Test profile/group identity framing."""

    def test_identity_parser_returns_exact_typed_fields(self) -> None:
        """Preserve the profile and group identities in their protocol roles."""
        payload = PROFILE.public_bytes_raw + GROUP.raw_bytes

        self.assertEqual(parse_group_identity_payload(payload), (PROFILE, GROUP))
        self.assertEqual(len(payload), PROFILE_GROUP_PREFIX_LENGTH)

    def test_identity_rejects_truncation_surplus_old_prefix_and_profile(self) -> None:
        """Reject malformed identity material before constructing command state."""
        valid = serialize_group_identity_payload(PROFILE, GROUP)
        cases = (valid[:-1],
                 valid + b'\x00',
                 b'\x01' + valid,
                 bytes(32) + valid[32:])

        for payload in cases:
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                parse_group_identity_payload(payload)


class TestProfileGroupFields(unittest.TestCase):
    """Test group names and member identity sequences."""

    def test_create_returns_name_and_ordered_members(self) -> None:
        """Parse all creation fields and preserve member order."""
        payload = serialize_group_create_payload(PROFILE, GROUP, GroupName('Team'), (ALICE, BOB))

        self.assertEqual(parse_group_create_payload(payload),
                         ParsedGroupCreatePayload(PROFILE, GROUP, GroupName('Team'), (ALICE, BOB)))

    def test_create_accepts_an_empty_member_sequence(self) -> None:
        """Allow creation of a group before contacts are added."""
        payload = serialize_group_create_payload(PROFILE, GROUP, GroupName('Team'), ())

        self.assertEqual(parse_group_create_payload(payload).members, ())

    def test_add_and_remove_return_the_same_typed_member_shape(self) -> None:
        """Apply identical validation to both membership command forms."""
        expected = ParsedGroupMembersPayload(PROFILE, GROUP, (ALICE, BOB))

        self.assertEqual(parse_group_add_payload(
            serialize_group_add_payload(PROFILE, GROUP, (ALICE, BOB))), expected)
        self.assertEqual(parse_group_remove_payload(
            serialize_group_remove_payload(PROFILE, GROUP, (ALICE, BOB))), expected)

    def test_rename_returns_all_typed_fields(self) -> None:
        """Decode a printable UTF-8 name after the scoped identity."""
        payload = serialize_group_rename_payload(PROFILE, GROUP, GroupName('Project Ω'))

        self.assertEqual(parse_group_rename_payload(payload),
                         ParsedGroupRenamePayload(PROFILE, GROUP, GroupName('Project Ω')))

    def test_create_requires_the_name_member_separator(self) -> None:
        """Reject an ambiguous creation payload before parsing members."""
        payload = serialize_group_identity_payload(PROFILE, GROUP) + b'Team'

        with self.assertRaisesRegex(ValidationError, 'no field separator'):
            parse_group_create_payload(payload)

    def test_rename_rejects_missing_or_invalid_group_name(self) -> None:
        """Reject malformed names at the authenticated command boundary."""
        identity = serialize_group_identity_payload(PROFILE, GROUP)
        cases = (identity,
                 identity + b'\xff',
                 identity + b'Team\n',
                 identity + b'A' * CryptoVarLength.PADDING,
                 identity + b'Team' + bytes(Separator.US_BYTE) + b'Blue')

        for payload in cases:
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                parse_group_rename_payload(payload)

    def test_members_reject_partial_duplicate_and_invalid_addresses(self) -> None:
        """Reject sequences that cannot identify distinct valid contacts."""
        identity = serialize_group_identity_payload(PROFILE, GROUP)
        cases = (identity + ALICE.serialize()[:-1],
                 identity + ALICE.serialize() + ALICE.serialize(),
                 identity + b'!' * len(ALICE.serialize()))

        for payload in cases:
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                parse_group_add_payload(payload)


if __name__ == '__main__':
    unittest.main()
