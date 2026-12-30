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

import time

from collections import deque
from typing import TYPE_CHECKING, TypeAlias

from src.backend.relay.gui_events import queue_relay_gui_contact_request
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.exceptions import CheckInputError, ignored, ValidationError
from src.common.statics import QueueSignal, RelayLimits
from src.common.types_custom import BoolUnitTesting
from src.common.utils.validators import validate_onion_addr

if TYPE_CHECKING:
    from src.common.queues import RelayQueue

ContactRoute: TypeAlias = tuple[OnionPublicKeyProfile, OnionPublicKeyContact]


def process_contact_request_manager(queues       : 'RelayQueue',
                                    unit_testing : BoolUnitTesting = BoolUnitTesting(False)
                                    ) -> None:
    """Process that handles received contact requests."""
    existing_contacts     : list[ContactRoute]  = []
    displayed_requests    : deque[ContactRoute] = deque()
    displayed_request_set : set[ContactRoute]   = set()

    address_queue   = queues.from_srv_to_crm_contact_request_addresses
    setting_queue   = queues.from_rec_to_crm_accept_requests_setting
    account_queue   = queues.from_crm_to_diff_comp_received_addresses
    dismissal_queue = queues.from_gui_to_crm_dismissed_contact_requests
    show_requests   = True

    while True:
        with ignored(EOFError, KeyboardInterrupt):
            existing_contacts = update_list_of_existing_contacts(queues,
                                                                 existing_contacts,
                                                                 displayed_requests,
                                                                 displayed_request_set)

            while address_queue.qsize() == 0:
                time.sleep(0.1)

                # Update existing contacts when provided
                existing_contacts = update_list_of_existing_contacts(queues,
                                                                     existing_contacts,
                                                                     displayed_requests,
                                                                     displayed_request_set)


            request = address_queue.get()

            # Apply the latest setting even when request traffic never becomes idle.
            while setting_queue.qsize() != 0:
                show_requests = setting_queue.get()

            # Dismissal permits the same account to request again on this profile.
            while dismissal_queue.qsize() != 0:
                dismissed_route = dismissal_queue.get()
                if dismissed_route in displayed_request_set:
                    displayed_requests.remove(dismissed_route)
                    displayed_request_set.remove(dismissed_route)

            # ┌────────────┐
            # │ Validation │
            # └────────────┘

            # Ignore if feature is disabled
            if not show_requests:
                continue

            # Ignore invalid
            try:
                validate_onion_addr(request.user_address)
                validate_onion_addr(request.contact_address)

                profile_pub_key = OnionPublicKeyProfile.from_onion_address(request.user_address)
                onion_pub_key   = OnionPublicKeyContact.from_onion_address(request.contact_address)

                request_route      = (profile_pub_key, onion_pub_key)
                profile_address    = request.user_address
                purp_onion_address = request.contact_address
            except (CheckInputError, TypeError, ValidationError):
                continue

            # Ignore from existing contacts
            if request_route in existing_contacts:
                continue

            # Ignore duplicate requests during a session
            if request_route in displayed_request_set:
                continue

            # ┌────────────────────────┐
            # │ Show and store request │
            # └────────────────────────┘

            queue_relay_gui_contact_request(queues,
                                            profile_address,
                                            purp_onion_address)

            account_queue.put((profile_pub_key, onion_pub_key))
            if len(displayed_requests) == RelayLimits.CONTACT_REQUEST_CACHE_SIZE:
                expired_key = displayed_requests.popleft()
                displayed_request_set.discard(expired_key)

            displayed_requests.append(request_route)
            displayed_request_set.add(request_route)

            # ---

            if unit_testing and queues.unit_test.qsize() != 0:
                break


def update_list_of_existing_contacts(queues                : 'RelayQueue',
                                     existing_contacts     : list[ContactRoute],
                                     displayed_requests    : deque[ContactRoute],
                                     displayed_request_set : set[ContactRoute],
                                     ) -> list[ContactRoute]:
    """Apply contact changes and allow requests again after a contact is removed."""
    queue = queues.from_rec_to_crm_contact_list_mgmt

    while queue.qsize() > 0:
        command, changing_onion_pub_keys, profile_pub_key = queue.get()
        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValueError('Contact-list update referenced an invalid profile identity.')
        changing_contacts = {(profile_pub_key, public_key) for public_key in changing_onion_pub_keys}

        if command == QueueSignal.RP_ADD_CONTACT_HEADER:
            existing_contacts = list(set(existing_contacts) | changing_contacts)
            displayed_request_set.difference_update(changing_contacts)
            retained_requests = [request for request in displayed_requests if request not in changing_contacts]
            displayed_requests.clear()
            displayed_requests.extend(retained_requests)
        elif command == QueueSignal.RP_REMOVE_CONTACT_HEADER:
            existing_contacts = list(set(existing_contacts) - changing_contacts)

    return existing_contacts
