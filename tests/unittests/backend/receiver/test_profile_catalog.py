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

from typing import cast, Iterator, Optional as O

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile, OnionServicePrivateKey
from src.common.entities.profile import ProfileReplica
from src.common.types_custom import IntOrderNo
from src.database.db_profiles import ProfileDirectory
from src.gui.receiver.backend_and_state.profile_catalog import ReceiverProfileCatalog

_checks = unittest.TestCase()


PROFILE_A = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\xd1' * 32))
PROFILE_B = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\xd2' * 32))


class FakeDirectory:
    """Provide deterministic profile rows and online statuses for catalog tests."""

    def __init__(self) -> None:
        """Create two profiles with the second profile selected."""
        self.active_profile_pub_key : OnionPublicKeyProfile                  = PROFILE_B
        self.items             : tuple[ProfileReplica, ...] = (ProfileReplica(PROFILE_A, 'Work', IntOrderNo(0), 0),
                                                               ProfileReplica(PROFILE_B, 'Personal', IntOrderNo(1), 0))

    def __iter__(self) -> Iterator[ProfileReplica]:
        """Iterate over the deterministic ProfileReplica objects."""
        return iter(self.items)

    @staticmethod
    def observed_status(profile_pub_key: OnionPublicKeyProfile) -> O[bool]:
        """Return the deterministic Relay status for the specified profile."""
        return {PROFILE_A: True, PROFILE_B: False}.get(profile_pub_key)

    def select_profile(self, profile_pub_key: OnionPublicKeyProfile) -> None:
        """Select the specified profile."""
        self.active_profile_pub_key = profile_pub_key


def test_receiver_profile_catalog_keeps_names_trusted_and_status_separate() -> None:
    catalog = ReceiverProfileCatalog()
    catalog.profiles = cast(ProfileDirectory, cast(object, FakeDirectory()))

    rows = catalog.list_profiles()

    _checks.assertEqual([row.name for row in rows], ['Work', 'Personal'])
    _checks.assertEqual([row.truncated_address for row in rows], [
        f'U:{PROFILE_A.short_address}',
        f'U:{PROFILE_B.short_address}',
    ])
    _checks.assertEqual([row.active for row in rows], [False, True])
    _checks.assertEqual([row.observed_online for row in rows], [True, False])
    _checks.assertTrue(all(row.unread_count == 0 for row in rows))


def test_receiver_gui_applies_process_local_transmitter_profile_selection() -> None:
    catalog = ReceiverProfileCatalog()
    catalog.profiles = cast(ProfileDirectory, cast(object, FakeDirectory()))

    catalog.select_profile_from_transmitter(PROFILE_A.public_bytes_raw)

    _checks.assertEqual([row.active for row in catalog.list_profiles()], [True, False])
