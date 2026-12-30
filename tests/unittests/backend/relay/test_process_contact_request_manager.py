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

from collections import deque
from multiprocessing.queues import Queue
from types import SimpleNamespace
from typing import cast
from unittest import mock

from src.backend.relay.entities import RelayProfileContactRequest
from src.backend.relay.process_contact_request_manager import (
    ContactRoute,
    process_contact_request_manager,
    update_list_of_existing_contacts,
)
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.queues import RelayQueue
from src.common.statics import QueueSignal
from src.common.types_compound import ContactListMgmtTuple
from src.common.types_custom import BoolUnitTesting
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


class CompletionSignal:
    """Expose a unit-test signal after a requested number of accepted accounts."""

    def __init__(self,
                 accepted_addresses : Queue[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]],
                 target            : int,
                 ) -> None:
        self.accepted_addresses = accepted_addresses
        self.target            = target

    def qsize(self) -> int:
        """Return nonzero once the manager has accepted the target count."""
        return int(self.accepted_addresses.qsize() >= self.target)


def manager_queues(*, accepted_target: int = 1) -> RelayQueue:
    """Return contact-request manager queues backed by in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        queues = RelayQueue()
    completion       = CompletionSignal(queues.from_crm_to_diff_comp_received_addresses, accepted_target)
    queues.unit_test = cast(Queue[BoolUnitTesting], cast(object, completion))
    return queues


class TestContactRequestManager(unittest.TestCase):
    """Test live filtering for profile-scoped contact requests."""

    def setUp(self) -> None:
        """Create two local profiles and remote contacts."""
        self.profile1 = nick_to_profile_pub_key('Work')
        self.profile2 = nick_to_profile_pub_key('Personal')
        self.alice    = nick_to_contact_pub_key('Alice')
        self.bob      = nick_to_contact_pub_key('Bob')

    def test_accepts_same_remote_contact_in_distinct_profiles(self) -> None:
        """Queue typed comparison identities while preserving destination profile scope."""
        single_profile = manager_queues()
        single_profile.from_srv_to_crm_contact_request_addresses.put(RelayProfileContactRequest(self.profile1.onion_address, self.alice.onion_address))
        with mock.patch('src.backend.relay.process_contact_request_manager.queue_relay_gui_contact_request') as gui:
            process_contact_request_manager(single_profile, BoolUnitTesting(True))

        self.assertEqual(single_profile.from_crm_to_diff_comp_received_addresses.get_nowait(), (self.profile1, self.alice))
        gui.assert_called_once_with(single_profile, self.profile1.onion_address, self.alice.onion_address)

        profiled = manager_queues(accepted_target=2)
        for profile in (self.profile1, self.profile2):
            profiled.from_srv_to_crm_contact_request_addresses.put(
                RelayProfileContactRequest(profile.onion_address, self.alice.onion_address))

        with mock.patch('src.backend.relay.process_contact_request_manager.queue_relay_gui_contact_request') as gui:
            process_contact_request_manager(profiled, BoolUnitTesting(True))

        self.assertEqual([profiled.from_crm_to_diff_comp_received_addresses.get_nowait() for _ in range(2)],
                         [(self.profile1, self.alice), (self.profile2, self.alice)])
        self.assertEqual(gui.call_args_list,
                         [mock.call(profiled, self.profile1.onion_address, self.alice.onion_address),
                          mock.call(profiled, self.profile2.onion_address, self.alice.onion_address)])

    def test_ignores_invalid_existing_and_duplicate_requests_before_next_unique_request(self) -> None:
        """Reject bad or suppressed routes without losing later valid arrivals."""
        queues = manager_queues(accepted_target=2)
        queues.from_rec_to_crm_contact_list_mgmt.put(
            (QueueSignal.RP_ADD_CONTACT_HEADER, [self.alice], self.profile1))
        requests = (RelayProfileContactRequest(self.profile1.onion_address, self.alice.onion_address),
                    RelayProfileContactRequest('not-a-profile', self.bob.onion_address),
                    RelayProfileContactRequest(self.profile1.onion_address, 'not-an-onion-address'),
                    RelayProfileContactRequest(self.profile2.onion_address, self.alice.onion_address),
                    RelayProfileContactRequest(self.profile2.onion_address, self.alice.onion_address),
                    RelayProfileContactRequest(self.profile1.onion_address, self.bob.onion_address))
        for request in requests:
            queues.from_srv_to_crm_contact_request_addresses.put(request)

        with mock.patch('src.backend.relay.process_contact_request_manager.queue_relay_gui_contact_request') as gui:
            process_contact_request_manager(queues, BoolUnitTesting(True))

        self.assertEqual([queues.from_crm_to_diff_comp_received_addresses.get_nowait() for _ in range(2)],
                         [(self.profile2, self.alice), (self.profile1, self.bob)])
        self.assertEqual(gui.call_count, 2)

    def test_setting_updates_while_idle_disable_then_reenable_requests(self) -> None:
        """Apply setting changes during idle polling and resume without restarting."""
        queues = manager_queues()
        sleeps = 0

        def release_request(_delay: float) -> None:
            """Release setting changes and requests across successive idle polls."""
            nonlocal sleeps
            sleeps += 1
            if sleeps == 1:
                raise KeyboardInterrupt
            if sleeps == 2:
                return
            if sleeps == 3:
                queues.from_rec_to_crm_accept_requests_setting.put(False)
                queues.from_srv_to_crm_contact_request_addresses.put(RelayProfileContactRequest(self.profile1.onion_address, self.alice.onion_address))
            elif sleeps == 4:
                queues.from_rec_to_crm_accept_requests_setting.put(True)
                queues.from_srv_to_crm_contact_request_addresses.put(RelayProfileContactRequest(self.profile1.onion_address, self.bob.onion_address))

        with mock.patch('src.backend.relay.process_contact_request_manager.time.sleep', side_effect=release_request), \
             mock.patch('src.backend.relay.process_contact_request_manager.queue_relay_gui_contact_request') as gui:
            process_contact_request_manager(queues, BoolUnitTesting(True))

        self.assertEqual(sleeps, 4)
        self.assertEqual(queues.from_crm_to_diff_comp_received_addresses.get_nowait(), (self.profile1, self.bob))
        gui.assert_called_once_with(queues, self.profile1.onion_address, self.bob.onion_address)

    def test_dismissal_allows_a_new_request_only_on_the_dismissed_profile(self) -> None:
        """Accept a repeat request after dismissal while retaining other profiles' requests."""
        queues = manager_queues(accepted_target=3)

        work_request     = RelayProfileContactRequest(self.profile1.onion_address, self.alice.onion_address)
        personal_request = RelayProfileContactRequest(self.profile2.onion_address, self.alice.onion_address)
        fallback         = RelayProfileContactRequest(self.profile1.onion_address, self.bob.onion_address)
        for request in (work_request, personal_request, personal_request, work_request, fallback):
            queues.from_srv_to_crm_contact_request_addresses.put(request)

        dismissals = queues.from_gui_to_crm_dismissed_contact_requests

        def dismiss_after_display(_queues          : RelayQueue,
                                  profile_address  : str,
                                  _contact_address : str,
                                  ) -> None:
            """Dismiss the work request once both profiles have displayed it."""
            if profile_address == self.profile2.onion_address:
                dismissals.put((self.profile1, self.bob))
                dismissals.put((self.profile1, self.alice))

        with mock.patch('src.backend.relay.process_contact_request_manager.queue_relay_gui_contact_request',
                        side_effect=dismiss_after_display) as gui:
            process_contact_request_manager(queues, BoolUnitTesting(True))

        accepted = [queues.from_crm_to_diff_comp_received_addresses.get_nowait() for _ in range(3)]
        self.assertEqual(accepted, [(self.profile1, self.alice), (self.profile2, self.alice), (self.profile1, self.alice)])
        self.assertEqual(gui.call_args_list,
                         [mock.call(queues, self.profile1.onion_address, self.alice.onion_address),
                          mock.call(queues, self.profile2.onion_address, self.alice.onion_address),
                          mock.call(queues, self.profile1.onion_address, self.alice.onion_address)])

    def test_bounded_duplicate_cache_expires_oldest_route(self) -> None:
        """Allow the oldest requester again after the bounded session cache rotates."""
        count    = 2
        contacts = [nick_to_contact_pub_key(f'requester-{index}') for index in range(count + 1)]
        queues   = manager_queues(accepted_target=count + 2)
        for contact in contacts:
            queues.from_srv_to_crm_contact_request_addresses.put(RelayProfileContactRequest(self.profile1.onion_address, contact.onion_address))
        queues.from_srv_to_crm_contact_request_addresses.put(RelayProfileContactRequest(self.profile1.onion_address, contacts[0].onion_address))

        limits = SimpleNamespace(CONTACT_REQUEST_CACHE_SIZE=count)
        with mock.patch('src.backend.relay.process_contact_request_manager.RelayLimits', limits), \
             mock.patch('src.backend.relay.process_contact_request_manager.queue_relay_gui_contact_request') as gui:
            process_contact_request_manager(queues, BoolUnitTesting(True))

        accepted = [queues.from_crm_to_diff_comp_received_addresses.get_nowait() for _ in range(count + 2)]
        self.assertEqual(accepted[0], (self.profile1, contacts[0]))
        self.assertEqual(accepted[-1], (self.profile1, contacts[0]))
        self.assertEqual(gui.call_count, count + 2)


class TestExistingContactUpdates(unittest.TestCase):
    """Test atomic updates to existing and displayed contact-route collections."""

    def setUp(self) -> None:
        """Create deterministic queue and route state."""
        self.queues  = manager_queues()
        self.profile = nick_to_profile_pub_key('Work')
        self.alice   = nick_to_contact_pub_key('Alice')
        self.bob     = nick_to_contact_pub_key('Bob')

    def test_add_prunes_displayed_route_and_remove_allows_it_again(self) -> None:
        """Apply single_profile and scoped events while preserving unrelated request order."""
        alice_route : ContactRoute = (self.profile, self.alice)
        bob_route   : ContactRoute = (self.profile, self.bob)

        displayed     = deque((alice_route, bob_route))
        displayed_set = {alice_route, bob_route}
        existing      = [bob_route]
        self.queues.from_rec_to_crm_contact_list_mgmt.put(
            (QueueSignal.RP_ADD_CONTACT_HEADER, [self.alice], self.profile))
        self.queues.from_rec_to_crm_contact_list_mgmt.put(
            (QueueSignal.RP_REMOVE_CONTACT_HEADER, [self.bob], self.profile))
        self.queues.from_rec_to_crm_contact_list_mgmt.put(cast(ContactListMgmtTuple, cast(object, (b'unknown', [self.bob], self.profile))))

        result = update_list_of_existing_contacts(self.queues,
                                                  existing,
                                                  displayed,
                                                  displayed_set)

        self.assertEqual(set(result), {alice_route})
        self.assertEqual(displayed, deque((bob_route,)))
        self.assertEqual(displayed_set, {bob_route})

    def test_rejects_non_profile_scope_without_mutating_state(self) -> None:
        """Fail closed when a contact-list event carries an untyped profile identity."""
        self.queues.from_rec_to_crm_contact_list_mgmt.put(cast(
            ContactListMgmtTuple, cast(object, (QueueSignal.RP_ADD_CONTACT_HEADER, [self.alice], 'not-a-profile'))))

        with self.assertRaisesRegex(ValueError, 'invalid profile identity'):
            update_list_of_existing_contacts(self.queues, [], deque(), set())


if __name__ == '__main__':
    unittest.main()
