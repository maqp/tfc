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

import queue
import unittest

from unittest import mock

from src.backend.relay.process_diff_check_addresses import get_address_from_user, process_address_diff_checker
from src.common.queues import RelayQueue
from src.common.types_custom import BoolUnitTesting, IntStdInFD
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestAddressDiffChecker(unittest.TestCase):
    """Test profile-scoped caches, similarity checks, and manual fallback selection."""

    def setUp(self) -> None:
        """Create typed local profiles and remote accounts."""
        self.queues   = relay_queues()
        self.profile1 = nick_to_profile_pub_key('Work')
        self.profile2 = nick_to_profile_pub_key('Personal')
        self.profile3 = nick_to_profile_pub_key('Unknown')
        self.alice    = nick_to_contact_pub_key('Alice')
        self.bob      = nick_to_contact_pub_key('Bob')

    def test_routes_cached_addresses_by_profile_and_uses_fallback_only_without_match(self) -> None:
        """Keep duplicate remote identities scoped and use each profile's own user identity."""
        self.queues.from_rec_to_diff_comp_public_keys.put(self.profile1)
        self.queues.from_rec_to_diff_comp_public_keys.put(self.profile2)
        self.queues.from_crm_to_diff_comp_received_addresses.put((self.profile1, self.alice))
        self.queues.from_crm_to_diff_comp_received_addresses.put((self.profile2, self.bob))

        for event in ((self.profile1, self.alice.onion_address),
                      (self.profile2, self.alice.onion_address),
                      (self.profile3, self.alice.onion_address),
                      (self.profile1, self.alice.onion_address)):
            self.queues.from_rec_to_diff_comp_purported_addresses.put(event)

        matcher = mock.Mock()
        matcher.ratio.side_effect = (1.0, 0.0, 0.0)
        with mock.patch('src.backend.relay.process_diff_check_addresses.difflib.SequenceMatcher',
                        return_value=matcher) as matcher_type, \
             mock.patch('src.backend.relay.process_diff_check_addresses.get_address_from_user',
                        side_effect=(self.alice, None)) as get_address, \
             mock.patch('src.backend.relay.process_diff_check_addresses.time.sleep'):
            process_address_diff_checker(self.queues, IntStdInFD(0), BoolUnitTesting(True))

        self.assertEqual(matcher_type.call_count, 3)
        self.assertEqual(get_address.call_args_list,
                         [mock.call(self.queues, {self.bob}, self.profile2),
                          mock.call(self.queues, {self.alice}, self.profile1)])

    def test_waits_for_initial_user_key_before_entering_idle_loop(self) -> None:
        """Do not compare accounts until Source has supplied its local profile identity."""
        sleep_count = 0

        def release_user_key(_delay: float) -> None:
            """Supply the required key after the first startup poll."""
            nonlocal sleep_count
            sleep_count += 1
            if sleep_count == 1:
                self.queues.from_rec_to_diff_comp_public_keys.put(self.profile1)

        with mock.patch('src.backend.relay.process_diff_check_addresses.time.sleep', side_effect=release_user_key):
            process_address_diff_checker(self.queues, IntStdInFD(0), BoolUnitTesting(True))

        self.assertEqual(sleep_count, 2)

    def test_production_mode_continues_after_idle_iteration(self) -> None:
        """Start another poll when the unit-test exit switch is disabled."""
        self.queues.from_rec_to_diff_comp_public_keys.put(self.profile1)
        with mock.patch('src.backend.relay.process_diff_check_addresses.time.sleep',
                        side_effect=(None, RuntimeError('stop'))):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_address_diff_checker(self.queues, IntStdInFD(0), BoolUnitTesting(False))

    def test_terminal_fallback_is_noninteractive_until_implemented(self) -> None:
        """Return no account without consuming or changing the supplied state."""
        addresses = {self.alice}
        self.assertIsNone(get_address_from_user(self.queues, addresses, self.profile1))
        self.assertEqual(addresses, {self.alice})


if __name__ == '__main__':
    unittest.main()
