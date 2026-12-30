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

from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import cast

from src.backend.transmitter.commands.management.group_models import group_display_from_group, GroupDisplay
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.database.db_settings import Settings
from tests.factories import create_contact, nick_to_profile_pub_key


class TestGroupDisplay(unittest.TestCase):
    """Test immutable presentation snapshots derived from stored groups."""

    def test_group_snapshot_preserves_order_identity_and_settings(self) -> None:
        """Project real members in group order without retaining mutable contact objects."""
        work  = nick_to_profile_pub_key('Work')
        alice = create_contact(profile_pub_key=work)
        bob   = create_contact('Bob', profile_pub_key=work)
        group = Group(group_name      = GroupName('Friends'),
                      group_id        = GroupID(b'\x01\x02\x03\x04'),
                      log_messages    = BoolLogMessages(True),
                      notifications   = BoolShowNotifications(False),
                      members         = [alice, bob],
                      settings        = cast(Settings, cast(object, SimpleNamespace(max_number_of_group_members=10))),
                      store_groups    = lambda: None,
                      profile_pub_key = work)

        display = group_display_from_group(group)

        self.assertEqual(display.name, 'Friends')
        self.assertEqual(display.group_id, group.group_id.hr_value)
        self.assertEqual(display.member_addresses, (alice.onion_address, bob.onion_address))
        self.assertIs(display.log_messages, True)
        self.assertIs(display.notifications, False)

    def test_display_is_frozen_slotted_value_data(self) -> None:
        """Prevent presentation snapshots from gaining or mutating fields."""
        display = GroupDisplay('Friends', '2VfUX', ('alice.onion',), True, False)

        with self.assertRaises(FrozenInstanceError):
            setattr(display, 'name', 'Changed')
        self.assertFalse(hasattr(display, '__dict__'))


if __name__ == '__main__':
    unittest.main()
