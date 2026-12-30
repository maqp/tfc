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

from unittest.mock import MagicMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.contact import Contact
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.message_log_selection import MessageLogSelection
from src.common.entities.window_name import WindowName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import WindowType


PROFILE_PRIVATE = OnionServicePrivateKey(b'\x61' * 32)
CONTACT_PRIVATE = OnionServicePrivateKey(b'\x62' * 32)


def keys() -> tuple[OnionPublicKeyProfile, OnionPublicKeyContact]:
    """Return deterministic profile and contact public key wrappers."""
    return (OnionPublicKeyProfile.from_private_key(PROFILE_PRIVATE),
            OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(CONTACT_PRIVATE.onion_pub_key.public_bytes_raw)))


class TestMessageLogSelection(unittest.TestCase):
    """Test system, contact, and group log-selection domain boundaries."""

    def test_factories_create_expected_targets_and_window_metadata(self) -> None:
        """Derive target type and UID from profile-owned contact and group objects."""
        profile, contact_key = keys()
        contact = MagicMock(spec=Contact, profile_pub_key=profile, onion_pub_key=contact_key)
        contact.nick = MagicMock(value='Bob')
        group = MagicMock(spec=Group, profile_pub_key=profile, group_id=GroupID(b'\x01\x02\x03\x04'))
        group.group_name = MagicMock(value='Friends')

        contact_selection = MessageLogSelection.for_contact(contact)
        group_selection   = MessageLogSelection.for_group(group)
        system_selection  = MessageLogSelection.for_system_messages()

        self.assertEqual((contact_selection.profile_pub_key,
                          contact_selection.contact_pub_key,
                          contact_selection.group_id,
                          contact_selection.window_name.value,
                          contact_selection.window_type,
                          contact_selection.window_uid),
                         (profile, contact_key, None, 'Bob', WindowType.CONTACT,
                          WindowUID.for_profile_contact(profile, contact_key)))

        self.assertEqual((group_selection.profile_pub_key,
                          group_selection.contact_pub_key,
                          group_selection.group_id,
                          group_selection.window_name.value,
                          group_selection.window_type,
                          group_selection.window_uid),
                         (profile, None, group.group_id, 'Friends', WindowType.GROUP,
                          WindowUID.for_profile_group(profile, group.group_id)))

        self.assertEqual((system_selection.profile_pub_key,
                          system_selection.contact_pub_key,
                          system_selection.group_id,
                          system_selection.window_name.value,
                          system_selection.window_type,
                          system_selection.window_uid),
                         (None, None, None, WindowType.SYSTEM_MESSAGES.capitalize(),
                          WindowType.SYSTEM_MESSAGES, WindowUID.system_messages()))

    def test_constructor_rejects_invalid_contact_group_and_system_targets(self) -> None:
        """Require one typed profile-scoped target or the fixed system target."""
        profile, contact_key = keys()
        group_id = GroupID(b'\x01\x02\x03\x04')

        system_target_error = 'The system message log requires the system window name and no profile.'
        cases = (
            ((None,       None,        None,     'System messages'),             'Message log selection had an invalid window name.'),
            ((b'profile', contact_key, None,     WindowName('Bob')),             'Message log selection had an invalid profile key.'),
            ((profile,    b'contact',  None,     WindowName('Bob')),             'Message log selection had an invalid contact key.'),
            ((profile,    None,        b'group', WindowName('Friends')),         'Message log selection had an invalid group ID.'),
            ((None,       None,        None,     WindowName('Other')),           system_target_error),
            ((profile,    None,        None,     WindowName('System messages')), system_target_error),
            ((None,       contact_key, None,     WindowName('Bob')),             'Message log selection must identify exactly one profile-scoped target.'),
            ((profile,    contact_key, group_id, WindowName('Both')),            'Message log selection must identify exactly one profile-scoped target.'),
        )
        for args, message in cases:
            with self.subTest(message=message):
                with self.assertRaises(ValidationError) as context:
                    MessageLogSelection(*args)  # type: ignore[arg-type]
                self.assertEqual(str(context.exception), message)
