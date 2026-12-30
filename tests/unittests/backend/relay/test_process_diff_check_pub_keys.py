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

# noinspection PyProtectedMember
from src.backend.relay.process_diff_check_pub_keys import _public_key_identity, process_pub_key_diff_checker
from src.common.queues import RelayQueue
from src.common.types_custom import BoolLocalTest, BoolUnitTesting
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


class TestPublicKeyDiffChecker(unittest.TestCase):
    """Test public-key cache identities across two profiles."""

    def setUp(self) -> None:
        """Create typed identities and queues."""
        self.queues  = relay_queues()
        self.profile = nick_to_profile_pub_key('Work')
        self.contact = nick_to_contact_pub_key('Alice')
        self.other_profile = nick_to_profile_pub_key('Personal')

    def test_caches_and_consumes_keys_with_exact_profile_scope(self) -> None:
        """Pop only the exact contact/profile identity and tolerate repeated purported keys."""
        self.queues.from_cli_to_diff_comp_received_x448_public_keys.put(
            (self.contact, mock.sentinel.other_profile_key, self.other_profile))
        self.queues.from_cli_to_diff_comp_received_x448_public_keys  .put((self.contact, mock.sentinel.profile_key, self.profile))
        self.queues.from_rec_to_diff_comp_user_input_x448_public_keys.put(
            (self.contact, 'purported-other-profile', self.other_profile))
        self.queues.from_rec_to_diff_comp_user_input_x448_public_keys.put(
            (self.contact, 'repeated-other-profile', self.other_profile))
        self.queues.from_rec_to_diff_comp_user_input_x448_public_keys.put((self.contact, mock.sentinel.purported_profile, self.profile))

        with mock.patch('src.backend.relay.process_diff_check_pub_keys._public_key_identity', wraps=_public_key_identity) as identity, \
             mock.patch('src.backend.relay.process_diff_check_pub_keys.time.sleep', side_effect=(None, None, None, RuntimeError('stop'))):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_pub_key_diff_checker(self.queues,
                                             BoolLocalTest(False),
                                             BoolUnitTesting(False))

        self.assertEqual(identity.call_args_list,
                         [mock.call(self.contact, self.other_profile),
                          mock.call(self.contact, self.profile),
                          mock.call(self.contact, self.other_profile),
                          mock.call(self.contact, self.other_profile),
                          mock.call(self.contact, self.profile)])

    def test_empty_unit_run_and_production_loop_continuation(self) -> None:
        """Exit one idle test cycle but continue polling in production mode."""
        with mock.patch('src.backend.relay.process_diff_check_pub_keys.time.sleep') as sleep:
            process_pub_key_diff_checker(self.queues, BoolLocalTest(True), BoolUnitTesting(True))
        sleep.assert_called_once_with(0.01)

        with mock.patch('src.backend.relay.process_diff_check_pub_keys.time.sleep',
                        side_effect=(None, RuntimeError('stop'))):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_pub_key_diff_checker(self.queues,
                                             BoolLocalTest(False),
                                             BoolUnitTesting(False))

    def test_identity_preserves_profile_and_contact_objects(self) -> None:
        """Return the exact objects used to partition cached material."""
        self.assertEqual(_public_key_identity(self.contact, self.profile), (self.profile, self.contact))
        self.assertEqual(_public_key_identity(self.contact, self.other_profile), (self.other_profile, self.contact))


if __name__ == '__main__':
    unittest.main()
